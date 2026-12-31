"""Minidump carving tests. The dumps and the PE inside them are synthesized here and contain no code."""
import re
import struct
from pathlib import Path

import pefile
import pytest

from malloop import config, minidump
from malloop.triage import search_file_strings, sniff_type, triage
from malloop.unpack import pick_primary, unpack_tree

BODY = b"decrypted payload body " * 20


def make_pe(body: bytes = BODY, dll: bool = False, code_size: int = 0x400) -> bytes:
    """A minimal PE32+ in file layout: headers in the first 0x400 bytes, then one section mapped at 0x1000."""
    raw_size = -(-len(body) // 0x200) * 0x200
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x80) + b"\x00" * 64
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x2022 if dll else 0x22)
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, code_size, 0, 0, 0x1000 if code_size else 0,
                      0x1000, 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x400, 0, 3, 0,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(128)
    dirs[32:40] = struct.pack("<II", 0x9000, 0x100)  # certificate table: a file offset, meaningless in memory
    section = struct.pack("<8sIIIIIIHHI", b".text", len(body), 0x1000, raw_size, 0x400, 0, 0, 0, 0, 0x60000020)
    head = dos + coff + opt + bytes(dirs) + section
    return head.ljust(0x400, b"\x00") + body.ljust(raw_size, b"\x00")


def mapped(pe: bytes) -> bytes:
    """What the loader makes of make_pe(): headers at 0, the section at 0x1000."""
    return pe[:0x400].ljust(0x1000, b"\x00") + pe[0x400:].ljust(0x1000, b"\x00")


def make_minidump(ranges: list[tuple[int, bytes]], modules: list[tuple[int, int, str]] = ()) -> bytes:
    """A full-memory minidump (what `procdump -ma` writes): a module list and a Memory64 list."""
    out = bytearray(struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, 2, 32, 0, 0, 2) + b"\x00" * 24)
    names = []
    for _, _, name in modules:
        names.append(len(out))
        out += struct.pack("<I", len(name) * 2) + name.encode("utf-16-le") + b"\x00\x00"
    mod_rva = len(out)
    out += struct.pack("<I", len(modules))
    for (base, size, _), rva in zip(modules, names, strict=True):
        out += struct.pack("<QIIII", base, size, 0, 0, rva) + b"\x00" * 84
    mod_size, mem_rva = len(out) - mod_rva, len(out)
    mem_size = 16 + 16 * len(ranges)
    out += struct.pack("<QQ", len(ranges), mem_rva + mem_size)
    for va, data in ranges:
        out += struct.pack("<QQ", va, len(data))
    out += b"".join(data for _, data in ranges)
    out[32:56] = struct.pack("<IIIIII", 4, mod_size, mod_rva, 9, mem_size, mem_rva)
    return bytes(out)


def carve(tmp_path, dump: bytes) -> tuple[dict, list[dict]]:
    path = tmp_path / "pid7.dmp"
    path.write_bytes(dump)
    root, *children = unpack_tree(path, tmp_path / "out")
    return root, children


def test_injected_image_is_rebuilt_from_memory(tmp_path):
    image = mapped(make_pe())
    # Split across two ranges, the way section protections split a real mapping.
    dump = make_minidump([(0x10000, b"\x00" * 64), (0x7FF000000000, image[:0x1000]), (0x7FF000001000, image[0x1000:])])
    root, (child,) = carve(tmp_path, dump)

    assert (root["type"], child["type"]) == ("minidump", "pe")
    assert "0x7ff000000000" in child["name"] and "not in the module list" in child["name"]
    pe = pefile.PE(child["path"])
    assert pe.sections[0].get_data().startswith(BODY)
    assert pe.OPTIONAL_HEADER.ImageBase == 0x7FF000000000
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size == 0  # or triage would call a memory image signed


def test_pe_still_in_file_layout_is_copied_unchanged(tmp_path):
    pe = make_pe()
    _, (child,) = carve(tmp_path, make_minidump([(0x20000, b"\x01" * 0x10 + pe + b"\x02" * 32)]))
    assert Path(child["path"]).read_bytes() == pe


def test_system_modules_are_skipped_but_the_main_image_is_kept(tmp_path):
    a, b, c = (mapped(make_pe(x * 100)) for x in (b"hollowed", b"kernel32", b"tempdll!"))
    root, children = carve(tmp_path, make_minidump(
        [(0x400000, a), (0x500000, b), (0x600000, c)],
        [(0x400000, 0x2000, "C:\\Windows\\System32\\svchost.exe"),   # main image: may be hollowed
         (0x500000, 0x2000, "C:\\Windows\\System32\\kernel32.dll"),
         (0x600000, 0x2000, "C:\\Windows\\Temp\\evil.dll")]))        # not a system directory
    assert [("svchost" in n["name"], "evil" in n["name"]) for n in children] == [(True, False), (False, True)]
    assert any("1 system module" in n for n in root["notes"])


def test_carve_limit_keeps_the_most_interesting_images(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CARVE_MAX_PES", 1)
    root, (child,) = carve(tmp_path, make_minidump(
        [(0x300000, mapped(make_pe(b"resource-only", code_size=0))), (0x400000, mapped(make_pe(b"main"))),
         (0x900000, mapped(make_pe(b"injected")))], [(0x400000, 0x2000, "C:\\x\\a.exe")]))
    assert "0x900000" in child["name"]
    assert any("2 more" in n for n in root["notes"])


def test_oversized_image_claim_is_refused(tmp_path):
    pe = bytearray(mapped(make_pe()))
    struct.pack_into("<I", pe, 0x80 + 24 + 56, 0xF0000000)  # SizeOfImage
    _, children = carve(tmp_path, make_minidump([(0x400000, bytes(pe))]))
    assert children == []


def test_malformed_pe_does_not_hide_the_others(tmp_path):
    """A sample can plant a header whose section table runs past the end of its own image."""
    bad = bytearray(mapped(make_pe()))
    struct.pack_into("<I", bad, 0x80 + 24 + 56, 0x100)             # SizeOfImage: smaller than the headers
    struct.pack_into("<I", bad, 0x80 + 24 + 240 + 12, 0x10)        # section VirtualAddress inside them
    struct.pack_into("<I", bad, 0x80 + 24 + 240 + 20, 0x10)        # so it isn't taken for file layout
    root, children = carve(tmp_path, make_minidump([(0x400000, bytes(bad)), (0x900000, mapped(make_pe()))]))
    assert ["0x900000" in n["name"] for n in children] == [True]


def test_failure_while_rebuilding_keeps_the_rest(tmp_path, monkeypatch):
    real = minidump._rebuild
    monkeypatch.setattr(minidump, "_rebuild", lambda d, pe: real(d, pe) if pe.base != 0x400000 else 1 / 0)
    root, children = carve(tmp_path, make_minidump([(0x400000, mapped(make_pe())), (0x900000, mapped(make_pe()))]))
    assert ["0x900000" in n["name"] for n in children] == [True]
    assert any("1 PE(s) could not be rebuilt" in n for n in root["notes"])


def _patched(dump: bytes, offset: int, value: bytes) -> bytes:
    return dump[:offset] + value + dump[offset + len(value):]


GOOD = make_minidump([(0x400000, mapped(make_pe()))], [(0x400000, 0x2000, "C:\\x\\a.exe")])


@pytest.mark.parametrize("dump", [
    GOOD[:40], GOOD[:300], b"MDMP", b"MDMP" + b"\xff" * 600,
    _patched(GOOD, 8, b"\xff" * 4),                                   # stream count
    _patched(GOOD, 12, b"\xff" * 4),                                  # directory offset
    _patched(GOOD, struct.unpack_from("<I", GOOD, 52)[0], b"\xff" * 8),   # memory range count
    _patched(GOOD, struct.unpack_from("<I", GOOD, 52)[0] + 8, b"\xff" * 8),   # memory data offset
    _patched(GOOD, struct.unpack_from("<I", GOOD, 40)[0], b"\xff" * 4),   # module count
])
def test_malformed_dumps_never_raise(tmp_path, dump):
    root, _ = carve(tmp_path, dump)
    assert root["type"] == "minidump"


def test_submitted_dump_is_triaged_and_yields_a_primary(tmp_path):
    path = tmp_path / "a.dmp"
    path.write_bytes(GOOD)
    assert sniff_type(path) == "minidump"
    nodes = unpack_tree(path, tmp_path / "out")
    reports = {n["id"]: triage(Path(n["path"]), config.YARA_RULES_DIR)[0] for n in nodes}
    assert pick_primary(nodes, reports)["type"] == "pe"


def test_string_search_covers_utf16_and_stops_at_the_limit(tmp_path):
    path = tmp_path / "a.dmp"
    wide = "wide-secret-value".encode("utf-16-le")
    path.write_bytes(b"MDMP" + b"\x00" * 5000 + wide + b"\x00\x00" + b"ascii-secret\x00" * 10)
    found = search_file_strings(path, re.compile("secret"), limit=3)
    assert found["matches"] == ["wide-secret-value", "ascii-secret", "ascii-secret"] and found["truncated"]
    assert path.read_bytes()[found["offsets"][0]:].startswith(wide)
