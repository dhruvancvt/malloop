"""Pulls embedded configuration (C2, keys, campaign ids) out of known malware families.

Works on raw bytes rather than on a parsed executable, so the same code handles a file on disk, an unpacked
payload and a memory dump. Nothing is executed. The input is hostile: every offset is bounds-checked, every loop
is capped, and each extractor has its own share of the time limit so one crafted region can't starve the others.

A config is reported only when something in it proves the match (an HMAC, valid padding on several values, a fully
parsed settings table, or a decrypted host:port), so a hit is strong evidence and a miss is none.
"""
import base64
import binascii
import hashlib
import hmac
import mmap
import re
import struct
import time
from collections.abc import Iterator
from pathlib import Path

from . import config

try:
    from Cryptodome.Cipher import AES
except ImportError:  # optional: only the AES-based .NET families need it
    AES = None

MAX_CONFIGS = 5
MAX_VALUE_CHARS = 200
MAX_C2 = 20
MAX_SETTINGS = 40
_MALFORMED = (struct.error, ValueError, IndexError)

HOST = r"(?=[^:,;|]*\.|localhost)[A-Za-z0-9][A-Za-z0-9.\-]{1,252}"
HOSTS_RE = re.compile(rf"{HOST}(?:,{HOST})*,?")
PORTS_RE = re.compile(r"\d{1,5}(?:,\d{1,5})*,?")
HOST_PORT_RE = re.compile(rf"({HOST}):(\d{{1,5}})")


class _OutOfTime(Exception):
    pass


class _Scan:
    """The bytes being searched, plus the current extractor's deadline."""

    def __init__(self, data):
        self.data = data
        self.size = len(data)
        self.deadline = 0.0

    def tick(self) -> None:
        if time.monotonic() >= self.deadline:
            raise _OutOfTime

    def find_all(self, needle: bytes) -> Iterator[int]:
        pos = self.data.find(needle)
        while pos != -1:
            self.tick()
            yield pos
            pos = self.data.find(needle, pos + 1)


def _clip(value: str) -> str:
    return value if len(value) <= MAX_VALUE_CHARS else value[:MAX_VALUE_CHARS] + "..."


def _text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1")


# ---------------------------------------------------------------- Cobalt Strike

BEACON_BLOCK = 0x1800
BEACON_START = b"\x00\x01\x00\x01\x00\x02\x00"  # setting 1 (protocol), type short, length 2
BEACON_KEYS = (0x69, 0x2E, 0x00)  # v3, v4, already decoded
BEACON_ALL_KEYS_MAX = 16 * 1024**2  # trying all 256 keys on a large dump would use up the time limit
BEACON_PROTOCOLS = {0: "http", 1: "dns", 2: "smb", 4: "tcp", 8: "https", 16: "tcp-bind"}
BEACON_SETTINGS = {3: "sleep_ms", 5: "jitter_percent", 9: "user_agent", 10: "post_uri", 15: "pipe_name",
                   26: "get_verb", 27: "post_verb", 29: "spawn_to_x86", 30: "spawn_to_x64", 40: "kill_date",
                   54: "host_header"}


def _beacon_settings(block: bytes) -> dict | None:
    out, pos = {}, 0
    while pos + 6 <= len(block):
        index, kind, length = struct.unpack_from(">HHH", block, pos)
        if index == 0:
            break
        value = block[pos + 6:pos + 6 + length]
        if index > 255 or kind not in (1, 2, 3) or len(value) != length or (kind < 3 and length != 2 * kind):
            return None
        out.setdefault(index, value if kind == 3 else int.from_bytes(value, "big"))
        pos += 6 + length
    ints_ok = all(isinstance(out.get(i, 0), int) for i in (1, 2, 37))
    return out if len(out) >= 5 and 2 in out and ints_ok else None


def _cobalt_strike(scan: _Scan) -> Iterator[dict]:
    keys = list(BEACON_KEYS)
    if scan.size <= BEACON_ALL_KEYS_MAX:
        keys += [k for k in range(256) if k not in BEACON_KEYS]
    for key in keys:
        scan.tick()
        table = bytes(b ^ key for b in range(256))
        for pos in scan.find_all(BEACON_START.translate(table)):
            found = _beacon_settings(scan.data[pos:pos + BEACON_BLOCK].translate(table))
            if found:
                yield _beacon_config(found, pos, key)


def _beacon_config(s: dict, pos: int, key: int) -> dict:
    protocol, port = BEACON_PROTOCOLS.get(s[1], str(s[1])), s[2]
    c2 = []
    domains = s.get(8)
    if isinstance(domains, bytes):
        parts = _text(domains).split(",")
        c2 = [f"{protocol}://{host}:{port}{uri}" for host, uri in zip(parts[::2], parts[1::2] + [""], strict=False)
              if host]
    settings = {"protocol": protocol, "port": port}
    for index, name in BEACON_SETTINGS.items():
        if index in s:
            value = _text(s[index]) if isinstance(s[index], bytes) else s[index]
            if value not in ("", 0):
                settings[name] = value
    keys = {"config_xor_key": hex(key)}
    if isinstance(s.get(7), bytes) and s[7].strip(b"\x00"):
        keys["rsa_public_key"] = s[7].rstrip(b"\x00").hex()
    return {"family": "Cobalt Strike", "offset": pos, "c2": c2, "keys": keys, "settings": settings,
            "campaign": str(s[37]) if 37 in s else None}


# ---------------------------------------------------------------- Remcos

REMCOS_NAME = struct.pack("<H", 8) + "SETTINGS".encode("utf-16le")
REMCOS_SEPARATORS = (b"|\x1e\x1e\x1f|", b"\x1e|@@", b"|")
REMCOS_MAX_BLOB = 64 * 1024
REMCOS_MUTEX, REMCOS_LICENSE = 0xE, 0x34
RT_RCDATA = 10


def _rc4(key: bytes, data: bytes) -> bytes:
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def _rcdata_settings(data, base: int, mapped: bool) -> bytes | None:
    """The RCDATA resource named SETTINGS of the PE at `base`, laid out as on disk or as `mapped` in memory."""
    pe = base + struct.unpack_from("<I", data, base + 0x3C)[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        return None
    n_sections, opt_size = struct.unpack_from("<H12xH", data, pe + 6)
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    rsrc_rva = struct.unpack_from("<I", data, pe + 24 + (128 if magic == 0x20B else 112))[0]
    sections = [struct.unpack_from("<IIII", data, pe + 24 + opt_size + 40 * i + 8) for i in range(min(n_sections, 96))]

    def offset(rva: int) -> int:
        if mapped:
            return base + rva
        for vsize, va, raw_size, raw in sections:
            if va <= rva < va + max(vsize, raw_size):
                return base + raw + rva - va
        raise ValueError("rva outside every section")

    root = offset(rsrc_rva)

    def entries(directory: int) -> list[tuple[int, int]]:
        named, ids = struct.unpack_from("<HH", data, directory + 12)
        return [struct.unpack_from("<II", data, directory + 16 + 8 * i) for i in range(min(named + ids, 256))]

    # Fixed depth (type, name, language), so a directory that points back at itself can't loop.
    for type_id, type_ptr in entries(root):
        if type_id != RT_RCDATA or not type_ptr >> 31:
            continue
        for name_id, name_ptr in entries(root + (type_ptr & 0x7FFFFFFF)):
            name_at = root + (name_id & 0x7FFFFFFF)
            if not (name_id >> 31 and name_ptr >> 31) or data[name_at:name_at + 18] != REMCOS_NAME:
                continue
            for _, leaf in entries(root + (name_ptr & 0x7FFFFFFF))[:1]:
                rva, size = struct.unpack_from("<II", data, root + leaf)
                start = offset(rva)
                return data[start:start + min(size, REMCOS_MAX_BLOB)]
    return None


def _remcos(scan: _Scan) -> Iterator[dict]:
    if scan.data.find(REMCOS_NAME) == -1:
        return
    for base in scan.find_all(b"MZ"):
        for mapped in (False, True):
            try:
                blob = _rcdata_settings(scan.data, base, mapped)
            except _MALFORMED:
                continue
            found = _remcos_config(blob, base) if blob else None
            if found:
                yield found
                break


def _remcos_config(blob: bytes, pos: int) -> dict | None:
    key = blob[1:1 + blob[0]]
    if not key or len(key) != blob[0]:
        return None
    plain = _rc4(key, blob[1 + len(key):])
    sep = next((s for s in REMCOS_SEPARATORS if s in plain), None)
    if sep is None:
        return None
    fields = [f.decode("latin-1") for f in plain.split(sep)]
    c2 = [":".join(m.groups()) for m in map(HOST_PORT_RE.match, re.split(r"[\x1e|]", fields[0])) if m]
    if not c2:
        return None
    out = {"family": "Remcos", "offset": pos, "c2": c2, "keys": {"rc4_key": key.hex()}, "settings": {},
           "campaign": fields[1] if len(fields) > 1 else None}
    if len(fields) > REMCOS_LICENSE:  # these positions hold for the long (v4 and later) layout only
        out["mutex"] = fields[REMCOS_MUTEX]
        out["settings"]["license"] = fields[REMCOS_LICENSE]
    return out


# ---------------------------------------------------------------- .NET families

MAX_STREAM = 16 * 1024**2
MAX_US_STRINGS = 20000
MAX_IL_BEFORE_METADATA = 4 * 1024**2
MAX_TOKENS = 64
MAX_MASTER_KEYS = 8  # each costs one 50,000-round PBKDF2 per salt
MAX_XOR_KEYS = 500
# ldstr <user string>; stsfld <static field>: how the C# compiler initialises a Settings class.
ASSIGN_RE = re.compile(rb"\x72(...)\x70\x80(...)\x04", re.S)
SALTED_FAMILIES = (
    ("AsyncRAT", bytes.fromhex("bfeb1e56fbcd973bb219022430a57843003d5644d21e62b9d4f180e7e6c33941")),
    ("DcRat", b"DcRatByqwqdanchun"),
    ("VenomRAT", b"VenomRATByVenom"),
)


class _DotNet:
    """User strings of one .NET module, with the static field each was assigned to when that can be recovered."""

    def __init__(self, data, root: int, il_start: int):
        version_len = struct.unpack_from("<I", data, root + 12)[0]
        if version_len > 255:
            raise ValueError("bad metadata version length")
        pos = root + 16 + version_len
        n_streams = struct.unpack_from("<H", data, pos + 2)[0]
        pos += 4
        streams = {}
        for _ in range(min(n_streams, 16)):
            off, size = struct.unpack_from("<II", data, pos)
            name = data[pos + 8:pos + 40].split(b"\x00", 1)[0]
            pos += 8 + (len(name) // 4 + 1) * 4
            streams.setdefault(name, data[root + off:root + off + min(size, MAX_STREAM)])
        self.strings = self._user_strings(streams.get(b"#US", b""))
        self.values = list(dict.fromkeys(self.strings.values()))
        self._assign = (streams, data, il_start, root)
        self._fields: dict[str, str] | None = None

    @staticmethod
    def _user_strings(heap: bytes) -> dict[int, str]:
        out, pos = {}, 1
        while pos < len(heap) and len(out) < MAX_US_STRINGS:
            at, first = pos, heap[pos]
            if first < 0x80:
                size, pos = first, pos + 1
            elif first < 0xC0:
                size, pos = struct.unpack_from(">H", heap, pos)[0] & 0x3FFF, pos + 2
            else:
                size, pos = struct.unpack_from(">I", heap, pos)[0] & 0x1FFFFFFF, pos + 4
            if size:
                out[at] = heap[pos:pos + size - 1].decode("utf-16le", "replace")
            pos += size
        return out

    def fields(self) -> dict[str, str]:
        """Field name -> string value. Parsed on demand: only modules with a candidate config need it."""
        if self._fields is None:
            streams, data, start, end = self._assign
            self._fields = {}
            try:
                names = _field_names(streams.get(b"#~", b""), streams.get(b"#Strings", b""))
            except _MALFORMED:
                names = []
            for m in ASSIGN_RE.finditer(data[start:end]) if names else ():
                offset, rid = (int.from_bytes(g, "little") for g in m.groups())
                if offset in self.strings and 0 < rid <= len(names):
                    self._fields.setdefault(names[rid - 1], self.strings[offset])
        return self._fields


def _field_names(tables: bytes, names: bytes) -> list[str]:
    """Names of all rows of the Field table (ECMA-335 II.22.15), indexed by row id - 1."""
    heaps = tables[6]
    valid = struct.unpack_from("<Q", tables, 8)[0]
    rows, pos = [0] * 64, 24
    for t in range(64):
        if valid >> t & 1:
            rows[t] = struct.unpack_from("<I", tables, pos)[0]
            pos += 4
    s, g, b = (4 if heaps & bit else 2 for bit in (1, 2, 4))

    def index(*targets: int, tag_bits: int = 0) -> int:
        return 4 if max(rows[t] for t in targets) >= 1 << (16 - tag_bits) else 2

    pos += rows[0] * (2 + s + 3 * g)  # Module
    pos += rows[1] * (index(0, 0x1A, 0x23, 1, tag_bits=2) + 2 * s)  # TypeRef
    pos += rows[2] * (4 + 2 * s + index(2, 1, 0x1B, tag_bits=2) + index(4) + index(6))  # TypeDef
    pos += rows[3] * index(4)  # FieldPtr
    size = 2 + s + b
    out = []
    for i in range(min(rows[4], 65535, max(0, len(tables) - pos) // size)):
        at = int.from_bytes(tables[pos + i * size + 2:pos + i * size + 2 + s], "little")
        out.append(names[at:at + 128].split(b"\x00", 1)[0].decode("utf-8", "replace"))
    return out


def _b64(value: str) -> bytes:
    if len(value) < 8 or len(value) % 4 or len(value) > 8192:
        return b""
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return b""


def _unpad(raw: bytes) -> str | None:
    n = raw[-1] if raw else 0
    if not 1 <= n <= 16 or raw[-n:] != bytes([n]) * n:
        return None
    try:
        text = raw[:-n].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if all(c.isprintable() or c in "\r\n\t" for c in text) else None


def _dotnet(scan: _Scan) -> Iterator[dict]:
    previous = 0
    for root in scan.find_all(b"BSJB"):
        try:
            module = _DotNet(scan.data, root, max(previous, root - MAX_IL_BEFORE_METADATA))
        except _MALFORMED:
            continue
        previous = root
        for extractor in (_asyncrat, _xworm, _redline):
            found = extractor(scan, module)
            if found:
                yield {**found, "offset": root}
                break


def _asyncrat(scan: _Scan, module: _DotNet) -> dict | None:
    """AsyncRAT, its forks and Quasar: base64(HMAC-SHA256 | IV | AES-256-CBC) under a PBKDF2 master key."""
    if AES is None:
        return None
    raw = {v: _b64(v) for v in module.values}
    tokens = [(v, r) for v, r in raw.items() if len(r) >= 64 and len(r) % 16 == 0][:MAX_TOKENS]
    if len(tokens) < 3:
        return None
    masters = [(r, False) for r in raw.values() if len(r) == 32 and r.isascii() and r.decode().isprintable()]
    masters += [(v.encode(), True) for v in module.values if re.fullmatch(r"[0-9A-F]{40}", v)]
    for master, quasar in masters[:MAX_MASTER_KEYS]:
        for family, salt in SALTED_FAMILIES[:1] if quasar else SALTED_FAMILIES:
            scan.tick()
            derived = hashlib.pbkdf2_hmac("sha1", master, salt, 50000, 96)
            plain = {}
            for token, r in tokens:
                if hmac.compare_digest(hmac.new(derived[32:], r[32:], "sha256").digest(), r[:32]):
                    value = _unpad(AES.new(derived[:32], AES.MODE_CBC, r[32:48]).decrypt(r[48:]))
                    if value is not None:
                        plain[token] = value
            if plain:
                return _dotnet_config("Quasar" if quasar else family, module, plain,
                                      {"master_key": master.decode(), "aes_key": derived[:32].hex()})
    return None


def _xworm(scan: _Scan, module: _DotNet) -> dict | None:
    """XWorm: base64(AES-256-ECB), keyed by the MD5 of the mutex copied to offsets 0 and 15."""
    if AES is None:
        return None
    tokens = [(v, r) for v in module.values if (r := _b64(v)) and len(r) % 16 == 0][:MAX_TOKENS]
    if len(tokens) < 3:
        return None
    for mutex in (v for v in module.values if re.fullmatch(r"[A-Za-z0-9]{16}", v)):
        scan.tick()
        md5 = hashlib.md5(mutex.encode()).digest()
        key = md5[:15] + md5 + b"\x00"
        cipher = AES.new(key, AES.MODE_ECB)
        plain = {t: v for t, r in tokens if (v := _unpad(cipher.decrypt(r))) is not None}
        if len(plain) >= 3:
            return {**_dotnet_config("XWorm", module, plain, {"aes_key": key.hex()}), "mutex": mutex}
    return None


def _redline(scan: _Scan, module: _DotNet) -> dict | None:
    """RedLine: base64(xor(base64(value))), with the XOR key stored next to it in clear."""
    tokens = [(v, r) for v in module.values if (r := _b64(v)) and len(r) % 4 == 0][:MAX_TOKENS]
    for key in [v for v in module.values if 3 <= len(v) <= 64 and v.isascii()][:MAX_XOR_KEYS] if tokens else ():
        scan.tick()
        k = key.encode()
        plain = {}
        for token, r in tokens:
            inner = bytes(c ^ k[i % len(k)] for i, c in enumerate(r))
            decoded = _b64(inner.decode("latin-1")) if inner.isascii() else b""
            if decoded and decoded.isascii() and decoded.decode().isprintable():
                plain[token] = decoded.decode()
        if any(all(map(HOST_PORT_RE.fullmatch, v.split("|"))) for v in plain.values()):
            return _dotnet_config("RedLine", module, plain, {"xor_key": key})
    return None


def _looks_like_hosts(value: str) -> bool:
    """Whether every comma-separated part is an IPv4 address or a domain, as opposed to a version or a file name."""
    return bool(HOSTS_RE.fullmatch(value)) and all(
        re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}|.*\.(?!(?:exe|dll|bat|vbs|js|ps1|tmp)$)[a-z]{2,24}", part, re.I)
        for part in value.rstrip(",").split(","))


def _dotnet_config(family: str, module: _DotNet, plain: dict[str, str], keys: dict) -> dict:
    """Turn decrypted values into a config, by field name where names survive and by shape where they don't."""
    settings, used = {}, set()
    for name, literal in module.fields().items():
        if literal in plain and literal not in used:  # a literal can be shared; its first field names it
            settings[name] = plain[literal]
            used.add(literal)
    # DcRat spells its fields Hos_ts, Por_ts, ... to dodge signatures.
    known = {name.replace("_", "").lower(): value for name, value in settings.items()}

    def named(*names: str) -> str | None:
        return next((known[n] for n in names if known.get(n)), None)

    values = list(plain.values())
    hosts = named("hosts", "host", "ip")
    guessed = not hosts
    if guessed:
        hosts = next((v for v in values if HOST_PORT_RE.match(v)), "") or next(filter(_looks_like_hosts, values), "")
    ports = named("ports", "port") or next((v for v in values if PORTS_RE.fullmatch(v)), "")
    c2 = []
    for host in filter(None, re.split(r"[,;|]", hosts)):
        c2 += [host] if ":" in host or not ports else [f"{host}:{p}" for p in ports.split(",") if p]
    paste = named("pastebin", "pasteurl")
    if paste and paste.startswith("http"):
        c2.append(paste)
    out = {"family": family, "c2": c2, "keys": keys, "settings": settings,
           "campaign": named("group", "groub", "tag", "id"), "mutex": named("mtx", "mutex")}
    unlabelled = [v for t, v in plain.items() if t not in used and v]
    if guessed and c2:
        out["c2_guessed"] = True
    if unlabelled:
        out["unlabelled"] = unlabelled
    return out


# ---------------------------------------------------------------- entry point

EXTRACTORS = (("Cobalt Strike", _cobalt_strike), ("Remcos", _remcos),
              ("AsyncRAT/DcRat/VenomRAT/Quasar/XWorm/RedLine", _dotnet))


def _finish(cfg: dict) -> dict:
    """Bound what one config can put in front of the model, and drop empty fields."""
    def clip(v):
        return _clip(v) if isinstance(v, str) else v

    out = {"family": cfg["family"], "offset": cfg["offset"], "c2": [_clip(c) for c in cfg["c2"][:MAX_C2]]}
    if cfg.get("c2_guessed"):  # field names were stripped or obfuscated, so the C2 was picked by its shape
        out["c2_guessed"] = True
    for key in ("campaign", "mutex"):
        if cfg.get(key):
            out[key] = _clip(cfg[key])
    out["keys"] = {k: v[:1024] for k, v in cfg["keys"].items()}
    out["settings"] = {_clip(k): clip(v) for k, v in list(cfg["settings"].items())[:MAX_SETTINGS]}
    if cfg.get("unlabelled"):
        out["unlabelled"] = [_clip(v) for v in cfg["unlabelled"][:MAX_SETTINGS]]
    return out


def extract_configs(path: Path) -> dict:
    """Run every extractor over `path`. Returns {"configs": [...], "families_checked": [...], "notes": [...]}."""
    size = path.stat().st_size
    limit = min(size, config.CONFIG_MAX_BYTES)
    configs, notes = [], []
    if AES is None:
        notes.append("pycryptodomex is not installed: AsyncRAT, DcRat, VenomRAT, Quasar and XWorm were skipped")
    if limit < size:
        notes.append(f"only the first {limit} of {size} bytes were searched")
    if limit > 0:
        with path.open("rb") as f, mmap.mmap(f.fileno(), limit, access=mmap.ACCESS_READ) as data:
            scan, seen = _Scan(data), set()
            for name, extractor in EXTRACTORS:
                scan.deadline = time.monotonic() + config.CONFIG_MAX_SECONDS / len(EXTRACTORS)
                kept = 0
                try:
                    for cfg in extractor(scan):
                        cfg = _finish(cfg)
                        identity = repr({k: v for k, v in cfg.items() if k != "offset"})
                        if identity in seen:  # dumps often hold several copies of the same config
                            continue
                        if kept == MAX_CONFIGS:
                            notes.append(f"{name}: more than {MAX_CONFIGS} distinct configs, the rest are omitted")
                            break
                        seen.add(identity)
                        configs.append(cfg)
                        kept += 1
                except _OutOfTime:
                    notes.append(f"{name}: time limit reached, the search is incomplete")
    if not configs:
        notes.append("No known config found. That is not evidence the file is benign: the family may be unsupported, "
                     "or the config may still be packed or encrypted here.")
    return {"configs": configs, "families_checked": [n for n, _ in EXTRACTORS], "notes": notes}
