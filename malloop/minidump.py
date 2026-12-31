"""Recover PE files from a process memory dump (the minidumps `procdump -ma` writes). Stdlib only, never executes.

A packed sample unpacks itself in memory, so its real payload is often only visible there. The dump comes from a
machine the sample controlled: every offset is checked against the file, and counts, sizes and hits are capped.
"""
import bisect
import mmap
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from . import config

MODULE_LIST, MEMORY_LIST, MEMORY64_LIST = 4, 5, 9
MAX_STREAMS, MAX_MODULES, MAX_RANGES, MAX_MZ_HITS, MAX_CANDIDATES = 256, 5000, 200_000, 1_000_000, 5000
MACHINES = {0x14C, 0x8664, 0x1C4, 0xAA64}
MZ = re.compile(rb"MZ")
SYSTEM_DIR = re.compile(r"^(?:\\\\\?\\)?[a-z]:\\windows\\(?:system32|syswow64|winsxs|assembly|microsoft\.net|systemapps)\\",
                        re.I)
# Order of interest when the carve limit bites: code the loader doesn't know about is what unpackers and injectors leave.
UNLISTED, MAIN, MODULE, EMBEDDED, NO_CODE = range(5)


class MinidumpError(Exception):
    pass


@dataclass
class _Module:
    base: int
    size: int
    name: str


@dataclass
class _Pe:
    base: int
    opt: int            # offset of the optional header from base
    opt_size: int
    is64: bool
    is_dll: bool
    sections: list[tuple[int, int, int, int]]  # virtual size, virtual address, raw size, raw pointer
    size: int
    raw_layout: bool
    priority: int = UNLISTED
    label: str = ""


class _Dump:
    def __init__(self, mm):
        self.mm = mm
        self.modules: list[_Module] = []
        ranges: list[tuple[int, int, int]] = []
        try:
            nstreams, directory = struct.unpack_from("<II", mm, 8)
            streams = [struct.unpack_from("<III", mm, directory + 12 * i) for i in range(min(nstreams, MAX_STREAMS))]
        except struct.error as e:
            raise MinidumpError("truncated or malformed header") from e
        for kind, _, rva in streams:
            try:
                if kind == MODULE_LIST:
                    self._read_modules(rva)
                elif kind == MEMORY64_LIST:
                    count, offset = struct.unpack_from("<QQ", mm, rva)
                    for i in range(min(count, MAX_RANGES)):
                        va, size = struct.unpack_from("<QQ", mm, rva + 16 + 16 * i)
                        ranges.append((va, size, offset))
                        offset += size
                elif kind == MEMORY_LIST:
                    count, = struct.unpack_from("<I", mm, rva)
                    ranges += [struct.unpack_from("<QII", mm, rva + 4 + 16 * i) for i in range(min(count, MAX_RANGES))]
            except struct.error:
                continue  # keep whatever was readable before the stream ran off the end of the file
        # Sorted and non-overlapping, so a read can never cost more than the bytes it covers.
        self.ranges: list[tuple[int, int, int]] = []
        end = 0
        for va, size, offset in sorted(ranges):
            size = min(size, len(mm) - offset)
            if size > 0 and va >= end:
                self.ranges.append((va, size, offset))
                end = va + size
        self.starts = [r[0] for r in self.ranges]
        self.by_base = sorted(self.modules, key=lambda m: m.base)
        self.bases = [m.base for m in self.by_base]

    def _read_modules(self, rva: int) -> None:
        count, = struct.unpack_from("<I", self.mm, rva)
        for i in range(min(count, MAX_MODULES)):
            base, size, _, _, name_rva = struct.unpack_from("<QIIII", self.mm, rva + 4 + 108 * i)
            try:
                length, = struct.unpack_from("<I", self.mm, name_rva)
            except struct.error:
                length = 0
            name = self.mm[name_rva + 4:name_rva + 4 + min(length, 1024)].decode("utf-16-le", errors="replace")
            self.modules.append(_Module(base, size, name))

    def read(self, va: int, size: int) -> bytearray:
        """`size` bytes at `va`; memory that isn't in the dump reads as zeros."""
        out = bytearray(size)
        i = max(0, bisect.bisect_right(self.starts, va) - 1)
        while i < len(self.ranges) and self.ranges[i][0] < va + size:
            start, length, offset = self.ranges[i]
            lo, hi = max(va, start), min(va + size, start + length)
            if lo < hi:
                out[lo - va:hi - va] = self.mm[offset + lo - start:offset + hi - start]
            i += 1
        return out

    def end_of_memory(self, va: int, size: int) -> int:
        """Where captured memory stops within [va, va + size)."""
        i = bisect.bisect_left(self.starts, va + size) - 1
        return min(va + size, self.ranges[i][0] + self.ranges[i][1]) if i >= 0 else va

    def module_at(self, va: int) -> _Module | None:
        i = bisect.bisect_right(self.bases, va) - 1
        return self.by_base[i] if i >= 0 and va < self.bases[i] + self.by_base[i].size else None


def _parse_pe(dump: _Dump, base: int) -> _Pe | None:
    lfanew, = struct.unpack("<I", dump.read(base + 60, 4))
    if not 4 <= lfanew <= 0x1000:
        return None
    head = dump.read(base + lfanew, 24)
    machine, nsections, _, _, _, opt_size, flags = struct.unpack("<HHIIIHH", head[4:])
    if head[:4] != b"PE\x00\x00" or machine not in MACHINES or not 1 <= nsections <= 96 or not 96 <= opt_size <= 1024:
        return None
    opt = lfanew + 24
    body = dump.read(base + opt, opt_size + 40 * nsections)
    magic, _, _, code_size, _, _, entry = struct.unpack_from("<HBBIIII", body)
    image_size, = struct.unpack_from("<I", body, 56)
    if magic not in (0x10B, 0x20B) or not image_size:
        return None
    sections = [struct.unpack_from("<IIII", body, opt_size + 40 * i + 8) for i in range(nsections)]
    first_va = min(s[1] for s in sections)
    first_raw = min((s[3] for s in sections if s[2]), default=first_va)
    # A mapped image has zero padding between its headers and first section. In file layout, section data is there.
    raw_layout = first_raw < first_va and any(dump.read(base + first_raw, min(first_va - first_raw, 0x1000)))
    size = max(raw_ptr + raw for _, _, raw, raw_ptr in sections) if raw_layout else image_size
    if size > config.CARVE_MAX_PE_BYTES:
        return None
    size = dump.end_of_memory(base, size) - base
    if size <= (first_raw if raw_layout else first_va):
        return None  # only the headers were captured
    if size < opt + opt_size + 40 * nsections:
        return None  # headers that run past the image itself: malformed, and there would be nowhere to patch them
    pe = _Pe(base, opt, opt_size, magic == 0x20B, bool(flags & 0x2000), sections, size, raw_layout)
    if not code_size and not entry:
        pe.priority = NO_CODE
    return pe


def _rebuild(dump: _Dump, pe: _Pe) -> bytes:
    """The PE as a file. A mapped image keeps its memory layout, with headers patched so file offsets equal RVAs."""
    image = dump.read(pe.base, pe.size)
    if pe.raw_layout:
        return bytes(image)
    alignment = image[pe.opt + 32:pe.opt + 36]
    image[pe.opt + 36:pe.opt + 40] = alignment                                       # FileAlignment
    if pe.is64:
        struct.pack_into("<Q", image, pe.opt + 24, pe.base & 0xFFFFFFFFFFFFFFFF)     # ImageBase
    else:
        struct.pack_into("<I", image, pe.opt + 28, pe.base & 0xFFFFFFFF)
    certificates = 144 if pe.is64 else 128  # a file offset, so it is meaningless here
    if certificates + 8 <= pe.opt_size:
        image[pe.opt + certificates:pe.opt + certificates + 8] = bytes(8)
    for i, (vsize, va, raw_size, _) in enumerate(pe.sections):
        in_file = max(0, min(-(-(vsize or raw_size) // 0x1000) * 0x1000, pe.size - va))
        struct.pack_into("<II", image, pe.opt + pe.opt_size + 40 * i + 16, in_file, va if in_file else 0)
    return bytes(image)


def _find(dump: _Dump) -> tuple[list[_Pe], int, bool]:
    found, system, hits = [], 0, 0
    main = dump.modules[0].base if dump.modules else None
    for start, size, offset in dump.ranges:
        for m in MZ.finditer(dump.mm, offset, offset + size):
            hits += 1
            if hits > MAX_MZ_HITS or len(found) >= MAX_CANDIDATES:
                return found, system, True
            base = start + m.start() - offset
            module = dump.module_at(base)
            if module and module.base != main and SYSTEM_DIR.match(module.name):
                system += module.base == base
                continue
            try:
                pe = _parse_pe(dump, base)
            except (struct.error, ValueError, OverflowError):
                pe = None  # one malformed header must not hide the other images
            if pe is None:
                continue
            if module is None:
                where = "not in the module list"
            elif module.base == base:
                pe.priority = MAIN if base == main else MODULE
                where = ("main image " if base == main else "module ") + module.name[-200:]
            else:
                pe.priority, where = EMBEDDED, f"embedded in {module.name[-200:]}"
            pe.label = f"<PE from memory @ {base:#x}, {where}>"
            found.append(pe)
    return found, system, False


def carve_pes(path: Path, dest: Path, budget) -> tuple[list[tuple[Path, str]], list[str]]:
    """Write the PEs found in the dump under `dest`, most interesting first. Raises MinidumpError if unreadable."""
    out, notes, failed = [], [], []
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        dump = _Dump(mm)
        if not dump.ranges:
            raise MinidumpError("no process memory in this dump")
        found, system, stopped = _find(dump)
        found.sort(key=lambda pe: (pe.priority, pe.base))
        if found:
            dest.mkdir(parents=True, exist_ok=True)
        for pe in found:
            if len(out) >= config.CARVE_MAX_PES:
                break
            try:
                budget.charge(nbytes=pe.size, files=1)
                target = dest / f"carved_{pe.base:#x}.{'dll' if pe.is_dll else 'exe'}"
                target.write_bytes(_rebuild(dump, pe))
            except Exception as e:  # malformed on purpose, or over budget: keep what was already recovered
                failed.append(e)
                continue
            out.append((target, pe.label))
    if out:
        notes.append("PEs were rebuilt from process memory: fine to analyze statically, but they may not run")
    if failed:
        notes.append(f"{len(failed)} PE(s) could not be rebuilt; the first: {failed[0]}")
    if left := len(found) - len(out) - len(failed):
        notes.append(f"{left} more PE(s) in memory not carved (limit {config.CARVE_MAX_PES})")
    if system:
        notes.append(f"{system} system module(s) skipped")
    if stopped:
        notes.append("scan stopped early: too many PE-like headers")
    return out, notes
