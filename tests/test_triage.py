import struct

from malloop.brief import build_brief
from malloop.triage import entropy, extract_iocs, pe_info, strings


def make_pe(exports, base=1, dll=True) -> bytes:
    """A minimal, non-runnable PE32+ whose code section is one `ret`. `exports` is a list of names in ordinal
    order: str or bytes for a named export, None for ordinal-only, (name, target) for a forwarder."""
    rva = 0x1000
    # The code comes first: an address inside the export directory's own range would mean "forwarder"
    blob = bytearray(b"\xc3".ljust(16, b"\x00") + bytes(40))

    def put(data: bytes) -> int:
        blob.extend(data)
        return rva + len(blob) - len(data)

    dll_name = put(b"fixture.dll\x00")
    functions, names = [], []
    for i, exp in enumerate(exports):
        name, target = exp if isinstance(exp, tuple) else (exp, None)
        functions.append(put(target.encode() + b"\x00") if target else rva)
        if name is not None:
            raw = name if isinstance(name, bytes) else name.encode()
            names.append((raw, put(raw + b"\x00"), i))
    names.sort()
    functions_rva = put(b"".join(struct.pack("<I", f) for f in functions))
    names_rva = put(b"".join(struct.pack("<I", n[1]) for n in names))
    ordinals_rva = put(b"".join(struct.pack("<H", n[2]) for n in names))
    blob[16:56] = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, dll_name, base, len(functions), len(names),
                            functions_rva, names_rva, ordinals_rva)
    size = len(blob)
    raw_size = (size + 0x1FF) & ~0x1FF

    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x2022 if dll else 0x0022)
    optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 0, 0, raw_size, 0, 0, rva, rva,
                           0x180000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, rva + ((size + 0xFFF) & ~0xFFF), 0x200,
                           0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += struct.pack("<II", rva + 16, size - 16) if exports else bytes(8)
    optional += bytes(15 * 8)
    section = struct.pack("<8sIIIIIIHHI", b".text", size, rva, raw_size, 0x200, 0, 0, 0, 0, 0x60000020)
    return (dos + b"PE\x00\x00" + coff + optional + section).ljust(0x200, b"\x00") + bytes(blob).ljust(raw_size, b"\x00")


def test_entropy_bounds():
    assert entropy(b"") == 0.0
    assert entropy(b"\x00" * 1000) == 0.0
    assert abs(entropy(bytes(range(256)) * 4) - 8.0) < 1e-9


def test_strings_ascii_and_utf16():
    # Wide strings in real binaries sit on aligned, null-padded boundaries
    data = b"\x00\x01hello world\x00\x00" + "wide string".encode("utf-16le") + b"\xff"
    found = strings(data)
    assert "hello world" in found
    assert "wide string" in found


def test_ioc_extraction():
    iocs = extract_iocs(["GET http://evil.example.xyz/payload.bin", "HKCU\\Software\\Run\\x", "10.1.2.3"])
    assert "http://evil.example.xyz/payload.bin" in iocs["url"]
    assert "10.1.2.3" in iocs["ipv4"]
    assert iocs["registry"] == ["HKCU\\Software\\Run\\x"]


def test_pe_info_lists_exports(tmp_path):
    dll = tmp_path / "x.dll"
    dll.write_bytes(make_pe(["StartW", None, ("Sleep", "KERNEL32.Sleep"), b"caf\xe9"], base=5))
    info = pe_info(dll)
    assert info["is_dll"] is True
    by_ordinal = {e["ordinal"]: e for e in info["exports"]}
    assert by_ordinal[5] == {"ordinal": 5, "name": "StartW"}
    assert by_ordinal[6] == {"ordinal": 6, "name": None}
    assert by_ordinal[7] == {"ordinal": 7, "name": "Sleep", "forwarder": "KERNEL32.Sleep"}
    assert by_ordinal[8] == {"ordinal": 8, "name": None}   # pefile drops invalid names; the ordinal still works


def test_pe_info_without_exports(tmp_path):
    exe = tmp_path / "x.exe"
    exe.write_bytes(make_pe([], dll=False))
    info = pe_info(exe)
    assert info["is_dll"] is False and info["exports"] == []


def test_brief_compacts_exports():
    """A side-loading proxy forwards hundreds of exports; the few it implements itself must stay visible."""
    exports = [{"ordinal": i, "name": f"Fwd{i}", "forwarder": f"real.Fwd{i}"} for i in range(1, 500)]
    exports += [{"ordinal": 500, "name": "Payload"}, {"ordinal": 501, "name": None}]
    pe = {"is_dll": True, "imports": {}, "exports": exports}
    out = build_brief({"triage": {"pe": pe}}, 60000)["triage"]["pe"]["exports"]
    assert out == {"count": 501, "forwarded": 499, "callable": ["#500 Payload", "#501"]}

    pe["exports"] = [{"ordinal": i, "name": "N" * 500} for i in range(1, 2000)]
    out = build_brief({"triage": {"pe": pe}}, 60000)["triage"]["pe"]["exports"]
    assert out["count"] == 1999 and len(out["callable"]) == 60 and out["callable_omitted"] == 1939
    assert max(map(len, out["callable"])) < 150
