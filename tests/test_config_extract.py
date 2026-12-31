"""Config extraction against synthetic fixtures: every blob below is built here, none of it comes from a sample."""
import base64
import hashlib
import hmac
import struct
from types import SimpleNamespace

import pytest
from Cryptodome.Cipher import AES

from malloop import config
from malloop.config_extract import extract_configs
from malloop.evidence import Run
from malloop.tools import ToolExecutor

ASYNC_SALT = bytes.fromhex("bfeb1e56fbcd973bb219022430a57843003d5644d21e62b9d4f180e7e6c33941")


# ---------------------------------------------------------------- fixture builders

def pad(b, n=4):
    return b + b"\x00" * (-len(b) % n)


def dotnet(settings, extra=()):
    """IL plus a metadata root whose static constructor assigns `settings` (field name -> string literal)."""
    names, us, il = b"\x00", b"\x00", b""
    fields = b""
    for rid, (name, value) in enumerate(settings, 1):
        raw = value.encode("utf-16le") + b"\x00"
        size = bytes([len(raw)]) if len(raw) < 0x80 else struct.pack(">H", 0x8000 | len(raw))
        il += b"\x72" + struct.pack("<I", 0x70000000 | len(us)) + b"\x80" + struct.pack("<I", 0x04000000 | rid)
        fields += struct.pack("<HHH", 0x16, len(names), 0)
        us += size + raw
        names += name.encode() + b"\x00"
    for value in extra:
        raw = value.encode("utf-16le") + b"\x00"
        us += bytes([len(raw)]) + raw
    # Tables: Module(1 row), TypeRef(1), TypeDef(1), Field(n). Small heaps, so every index is 2 bytes.
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, 0b10111, 0)
    tables += struct.pack("<4I", 1, 1, 1, len(settings))
    tables += bytes(10) + bytes(6) + bytes(14) + fields
    streams = [(b"#~", pad(tables)), (b"#Strings", pad(names)), (b"#US", pad(us))]
    version = pad(b"v4.0.30319\x00")
    head = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version + struct.pack("<HH", 0, len(streams))
    off = len(head) + sum(8 + len(pad(n + b"\x00")) for n, _ in streams)
    body = b""
    for name, data in streams:
        head += struct.pack("<II", off + len(body), len(data)) + pad(name + b"\x00")
        body += data
    return b"\x00" * 64 + il + b"\x2a" + head + body


def pkcs7(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def sealed(value, password, salt):
    dk = hashlib.pbkdf2_hmac("sha1", password, salt, 50000, 96)
    iv = b"\x07" * 16
    body = iv + AES.new(dk[:32], AES.MODE_CBC, iv).encrypt(pkcs7(value.encode()))
    return base64.b64encode(hmac.new(dk[32:], body, "sha256").digest() + body).decode()


def async_sample(salt=ASYNC_SALT, rename=lambda n: n):
    pw = b"0123456789abcdefghijABCDEFGHIJ_k"
    values = [("Ports", "6606,7707"), ("Hosts", "c2.example.com,198.51.100.7"), ("Version", "0.5.8B"),
              ("MTX", "AsyncMutex_x"), ("Pastebin", "null"), ("Group", "winter-campaign")]
    rows = [(rename(n), sealed(v, pw, salt)) for n, v in values]
    return dotnet(rows + [(rename("Key"), base64.b64encode(pw).decode())])


def xworm_sample():
    mutex = "aB3dE6gH9jK2mN5p"
    md5 = hashlib.md5(mutex.encode()).digest()
    cipher = AES.new(md5[:15] + md5 + b"\x00", AES.MODE_ECB)
    values = [("Host", "worm.example.net"), ("Port", "7000"), ("KEY", "<123456789>"), ("SPL", "<Xwormmm>"),
              ("Groub", "XWorm V5.6")]
    return dotnet([(n, base64.b64encode(cipher.encrypt(pkcs7(v.encode()))).decode()) for n, v in values]
                  + [("Mutex", mutex)])


def redline_sample():
    key = "Gambling"

    def enc(v):
        inner = base64.b64encode(v.encode())
        return base64.b64encode(bytes(b ^ ord(key[i % len(key)]) for i, b in enumerate(inner))).decode()

    return dotnet([("IP", enc("203.0.113.9:32500")), ("ID", enc("cheat_build")), ("Message", ""), ("Key", key)])


def beacon(xor=0x2E, server=b"c2.example.com,/ca,198.51.100.9,/fwlink", server_len=256):
    def short(i, v):
        return struct.pack(">HHHH", i, 1, 2, v)

    def integer(i, v):
        return struct.pack(">HHHI", i, 2, 4, v)

    def data(i, v, n):
        return struct.pack(">HHH", i, 3, n) + v.ljust(min(n, 512), b"\x00")

    block = (short(1, 8) + short(2, 443) + integer(3, 60000) + integer(4, 1048576) + short(5, 37)
             + data(7, b"\x30\x81\x9f" + b"\x11" * 20, 256) + data(8, server, server_len)
             + data(9, b"Mozilla/5.0 (test)", 128) + data(10, b"/submit.php", 64) + integer(37, 305419896))
    return bytes(b ^ xor for b in block.ljust(0x1000, b"\x00"))


def rc4(key, data):
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for b in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def remcos_sample(mapped=False):
    fields = [b""] * 0x39
    fields[0] = b"rem.example.org:2404:1\x1e198.51.100.3:2405:0\x1e"
    fields[1], fields[0xE], fields[0x34] = b"RemoteHost", b"Rmc-ABC123", b"LICENSE0"
    key = b"\x5a\xc3remcos-key"
    blob = bytes([len(key)]) + key + rc4(key, b"|\x1e\x1e\x1f|".join(fields))
    rva = 0x2000
    name = struct.pack("<H", 8) + "SETTINGS".encode("utf-16le")

    def directory(named, ids, entry_id, target):
        return struct.pack("<IIHHHHII", 0, 0, 0, 0, named, ids, entry_id, target)

    rsrc = (directory(0, 1, 10, 0x80000000 | 24) + directory(1, 0, 0x80000000 | 88, 0x80000000 | 48)
            + directory(0, 1, 1033, 72) + struct.pack("<IIII", rva + 112, len(blob), 0, 0)
            + name.ljust(24, b"\x00") + blob)
    pe = bytearray(b"MZ".ljust(0x40, b"\x00"))
    pe[0x3C:0x40] = struct.pack("<I", 0x40)
    opt = bytearray(224)
    opt[0:2] = struct.pack("<H", 0x10B)
    opt[92:96] = struct.pack("<I", 16)
    opt[112:120] = struct.pack("<II", rva, len(rsrc))
    pe += b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(opt), 0x102) + opt
    pe += b".rsrc\x00\x00\x00" + struct.pack("<IIII", len(rsrc), rva, len(rsrc), 0x200) + bytes(16)
    return bytes(pe.ljust(rva if mapped else 0x200, b"\x00") + rsrc)


def extract(tmp_path, data):
    path = tmp_path / "f"
    path.write_bytes(data)
    return extract_configs(path)


def only(tmp_path, data):
    (cfg,) = extract(tmp_path, data)["configs"]
    return cfg


# ---------------------------------------------------------------- families

@pytest.mark.parametrize("xor", [0x69, 0x2E, 0x00, 0xA7])
def test_cobalt_strike(tmp_path, xor):
    cfg = only(tmp_path, b"junk" * 100 + beacon(xor))
    assert cfg["family"] == "Cobalt Strike"
    assert cfg["offset"] == 400
    assert cfg["c2"] == ["https://c2.example.com:443/ca", "https://198.51.100.9:443/fwlink"]
    assert cfg["campaign"] == "305419896"
    assert cfg["keys"]["rsa_public_key"].startswith("30819f")
    assert cfg["settings"]["sleep_ms"] == 60000
    assert cfg["settings"]["user_agent"] == "Mozilla/5.0 (test)"


@pytest.mark.parametrize("salt,family", [(ASYNC_SALT, "AsyncRAT"), (b"DcRatByqwqdanchun", "DcRat"),
                                         (b"VenomRATByVenom", "VenomRAT")])
def test_asyncrat_family(tmp_path, salt, family):
    cfg = only(tmp_path, async_sample(salt))
    assert cfg["family"] == family
    assert cfg["c2"] == ["c2.example.com:6606", "c2.example.com:7707", "198.51.100.7:6606", "198.51.100.7:7707"]
    assert cfg["campaign"] == "winter-campaign"
    assert cfg["mutex"] == "AsyncMutex_x"
    assert cfg["keys"]["master_key"] == "0123456789abcdefghijABCDEFGHIJ_k"


def test_asyncrat_published_ciphertext(tmp_path):
    """Independent check of salt, rounds and layout: strings published in a write-up of a real sample.
    https://ry0dan.github.io/malware%20analysis/Asynk-RAT-config-extraction-and-analysis"""
    token = "AsThqX5KZ6WplfL8XLzUQxxWNV6t0X70DWkneLsvvuNaI5AMR8ic05YaC/q4KPEr/DhJVAd8YNGgqZEIZrDNeQ=="
    filler = [("a", base64.b64encode(b"a" * 64).decode()), ("b", base64.b64encode(b"b" * 64).decode())]
    cfg = only(tmp_path, dotnet([("Ports", token), ("Key", "emFVd1BMcnk5amFrQUxyYVQzRFUxN0Z6Q015SlZ5S0g=")] + filler))
    assert cfg["family"] == "AsyncRAT"
    assert cfg["settings"]["Ports"].isprintable()


def test_obfuscated_field_names_still_give_c2(tmp_path):
    cfg = only(tmp_path, async_sample(rename=lambda n: "\u0001" + n[::-1]))
    assert cfg["c2"] == ["c2.example.com:6606", "c2.example.com:7707", "198.51.100.7:6606", "198.51.100.7:7707"]
    assert cfg["c2_guessed"] is True
    assert "campaign" not in cfg  # can't tell which value is the campaign, so it isn't guessed
    assert "winter-campaign" in cfg["settings"].values()


def test_fields_obfuscated_to_the_same_name_lose_no_values(tmp_path):
    cfg = only(tmp_path, async_sample(rename=lambda n: "\u200b"))
    assert {"winter-campaign", "AsyncMutex_x"} <= {*cfg["settings"].values(), *cfg["unlabelled"]}


def test_guessed_host_is_not_a_version_or_file_name(tmp_path):
    pw = b"k" * 32
    rows = [(f"f{i}", sealed(v, pw, ASYNC_SALT)) for i, v in
            enumerate(["0.5.8B", "svchost.exe", "443", "c2.example.com"])]
    cfg = only(tmp_path, dotnet(rows + [("k", base64.b64encode(pw).decode())]))
    assert cfg["c2"] == ["c2.example.com:443"]


def test_quasar(tmp_path):
    key = "A1B2C3D4E5F60718293A4B5C6D7E8F9001122334"
    rows = [("VERSION", "1.4.1"), ("HOSTS", "q.example.com:4782;"), ("MUTEX", "f00d-1"), ("TAG", "Office04")]
    cfg = only(tmp_path, dotnet([(n, sealed(v, key.encode(), ASYNC_SALT)) for n, v in rows]
                                + [("ENCRYPTIONKEY", key)]))
    assert (cfg["family"], cfg["c2"], cfg["campaign"]) == ("Quasar", ["q.example.com:4782"], "Office04")


def test_xworm(tmp_path):
    cfg = only(tmp_path, xworm_sample())
    assert (cfg["family"], cfg["c2"]) == ("XWorm", ["worm.example.net:7000"])
    assert (cfg["campaign"], cfg["mutex"]) == ("XWorm V5.6", "aB3dE6gH9jK2mN5p")


def test_redline(tmp_path):
    cfg = only(tmp_path, redline_sample())
    assert (cfg["family"], cfg["c2"], cfg["campaign"]) == ("RedLine", ["203.0.113.9:32500"], "cheat_build")
    assert cfg["keys"]["xor_key"] == "Gambling"


@pytest.mark.parametrize("mapped", [False, True])
def test_remcos_on_disk_and_mapped_in_a_dump(tmp_path, mapped):
    cfg = only(tmp_path, b"\xcc" * 77 + remcos_sample(mapped))
    assert (cfg["family"], cfg["c2"]) == ("Remcos", ["rem.example.org:2404", "198.51.100.3:2405"])
    assert (cfg["campaign"], cfg["mutex"]) == ("RemoteHost", "Rmc-ABC123")


def test_finds_every_family_in_one_dump_and_reports_copies_once(tmp_path):
    found = extract(tmp_path, bytes(5000).join([b"MDMP", beacon(), xworm_sample(), beacon(), remcos_sample()]))
    assert sorted(c["family"] for c in found["configs"]) == ["Cobalt Strike", "Remcos", "XWorm"]


# ---------------------------------------------------------------- hostile and boring input

@pytest.mark.parametrize("data", [b"", b"MZ", b"hello world " * 500, b"BSJB" * 3000, b"MZ" + b"\xff" * 5000],
                         ids=["empty", "stub", "text", "bsjb-spam", "bad-lfanew"])
def test_no_config_is_an_answer_not_an_error(tmp_path, data):
    r = extract(tmp_path, data)
    assert r["configs"] == []
    assert any("not evidence" in n for n in r["notes"])


@pytest.mark.parametrize("build", [beacon, async_sample, xworm_sample, redline_sample, remcos_sample])
def test_truncated_and_corrupted_fixtures_never_raise(tmp_path, build):
    good = build()
    step = max(1, len(good) // (10 if build is async_sample else 40))
    for cut in range(0, len(good), step):
        extract(tmp_path, good[:cut])
        extract(tmp_path, good[:cut] + b"\xff" * 8 + good[cut + 8:])


def test_beacon_value_longer_than_the_block_is_rejected(tmp_path):
    assert extract(tmp_path, beacon(server_len=0xFFFF))["configs"] == []


def test_tampered_asyncrat_values_fail_the_hmac(tmp_path):
    rows = [(f"F{i}", base64.b64encode(bytes([i]) * 64).decode()) for i in range(6)]
    assert extract(tmp_path, dotnet(rows + [("Key", base64.b64encode(b"k" * 32).decode())]))["configs"] == []


def test_resource_directory_loop_terminates(tmp_path):
    pe = bytearray(remcos_sample())
    pe[0x200 + 20:0x200 + 24] = struct.pack("<I", 0x80000000)  # type entry points back at the root
    assert extract(tmp_path, bytes(pe))["configs"] == []


def test_scan_is_capped_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CONFIG_MAX_BYTES", 1000)
    r = extract(tmp_path, bytes(2000) + beacon())
    assert r["configs"] == []
    assert any("first 1000 of" in n for n in r["notes"])


def test_time_budget_stops_the_scan_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CONFIG_MAX_SECONDS", 0)
    assert any("time limit" in n for n in extract(tmp_path, async_sample())["notes"])


def test_long_values_are_clipped(tmp_path):
    cfg = only(tmp_path, beacon(server=b"a" * 400 + b".example.com,/x", server_len=512))
    assert all(len(u) < 300 for u in cfg["c2"])


# ---------------------------------------------------------------- the agent tool

@pytest.fixture
def executor(tmp_path):
    nodes = []
    for i, data in enumerate((b"nothing here", xworm_sample())):
        p = tmp_path / f"n{i}"
        p.write_bytes(data)
        nodes.append({"id": f"n{i}", "path": str(p), "name": p.name, "type": "unknown", "duplicate_of": None})
    run = Run.create(tmp_path / "runs", tmp_path / "n0", "0" * 64)
    return ToolExecutor(run, None, SimpleNamespace(available=False), [], nodes, {}, nodes[0])


def test_tool_defaults_to_the_current_target_and_is_logged(executor):
    r = executor.execute("extract_config", {})
    assert (r["target"], r["configs"]) == ("n0", [])
    assert executor.run.actions[-1]["tool"] == "extract_config"


def test_tool_reads_another_node_without_switching(executor):
    r = executor.execute("extract_config", {"node_id": "n1"})
    assert (r["target"], r["configs"][0]["family"]) == ("n1", "XWorm")
    assert executor.target["id"] == "n0"


def test_tool_only_accepts_known_nodes(executor):
    assert "error" in executor.execute("extract_config", {"node_id": "../../etc/passwd"})
    assert "error" in executor.execute("extract_config", {"path": "/etc/passwd"})
