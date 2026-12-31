"""The fixed action catalog. The agent can ONLY request these; each is validated and executed deterministically."""
import json
import re
from collections import Counter
from pathlib import Path, PureWindowsPath

from . import config
from .evidence import Run
from .sandbox import Sandbox
from .static_analysis import Ghidra, run_static
from .triage import search_file_strings, triage
from .unpack import Budget, extend_tree

READ_MAX_BYTES = 8000
HEX_MAX_BYTES = 1024
NEW_FILES_MAX = 15          # new files listed in a run_dynamic result; list_extracted has the rest
DROPS_MAX = 60              # entries of the guest's dropped-file list that are looked at
_DROP_ARTIFACT = re.compile(r"drop\d{1,3}\.bin", re.A)
_DUMP_ARTIFACT = re.compile(r"pid(\d{1,10})\.dmp", re.A)
_DOS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)", re.I)


def safe_name(guest_path: str) -> str:
    """The base name of a path reported by the guest, made safe to create on the host. Keeps the extension, which
    decides how scripts are typed and how the guest launches a file."""
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", PureWindowsPath(guest_path).name.rstrip(". "))
    if not name.strip("._"):
        return "file"
    if _DOS_DEVICE.match(name):
        name = "_" + name
    suffix = PureWindowsPath(name).suffix[:20]
    return name if len(name) <= 100 else name[:100 - len(suffix)] + suffix


def _looks_text(data: bytes) -> bool:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if not data or b"\x00" in data:
        return not data
    printable = sum(32 <= b < 127 or b in (9, 10, 13) or b >= 128 for b in data)
    return printable / len(data) > 0.9


def _decode_text(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _hexdump(data: bytes, base: int) -> str:
    lines = []
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{base + i:08x}  {row.hex(' '):<47}  {ascii_}")
    return "\n".join(lines)


# Types the Windows analysis guest can meaningfully execute.
WINDOWS_RUNNABLE = {"pe", "script", "ole", "pdf", "zip", "unknown"}

TOOLS = [
    {
        "name": "decompile_function",
        "description": "Decompile one function with Ghidra. Target is a hex address (e.g. 0x401000) or a function name from the static report.",
        "input_schema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "xrefs",
        "description": "Get callers/callees of a function (address or name), or find which functions reference a string.",
        "input_schema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "search_strings",
        "description": "Regex search over all extracted strings (static + FLOSS-decoded). Returns up to 100 matches. On a memory dump it searches the whole dump and also returns file offsets for read_file.",
        "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]},
    },
    {
        "name": "read_file",
        "description": "Read a byte range of the current target. Text (scripts, configs, documents) is returned decoded; binary data is returned as a hex dump (at most 1024 bytes). Use this to read script samples in full instead of search_strings.",
        "input_schema": {
            "type": "object",
            "properties": {
                "offset": {"type": "integer", "minimum": 0},
                "length": {"type": "integer", "minimum": 1, "maximum": READ_MAX_BYTES},
            },
        },
    },
    {
        "name": "list_extracted",
        "description": "List every file available for analysis: those unpacked from the submitted container (zip/dmg/...), files the sample dropped during run_dynamic, memory dumps, and PEs rebuilt from dumps. Gives type, size, entropy, YARA hits, origin and notes. Node ids are used by switch_target. If the result has next_offset, call again with that offset for more.",
        "input_schema": {"type": "object", "properties": {"offset": {"type": "integer", "minimum": 0}}},
    },
    {
        "name": "switch_target",
        "description": "Make a different extracted file the current analysis target: runs triage + full static analysis on it and points decompile/xrefs/search_strings/run_dynamic at it.",
        "input_schema": {"type": "object", "properties": {"node_id": {"type": "string"}}, "required": ["node_id"]},
    },
    {
        "name": "run_dynamic",
        "description": (
            "Detonate the sample in a fresh snapshot of the isolated analysis VM and collect Sysmon, process, file, "
            "registry and network telemetry, plus a `pcap` summary of the guest's traffic captured on the host. "
            "Expensive: consumes the dynamic time budget. network='none': nothing answers, so name lookups fail and "
            "only hardcoded-IP connection attempts appear. 'simulated': every DNS name resolves to a sinkhole address "
            "in 192.0.2.0/24, so the sample goes on to connect and its targets and ports show up in the pcap "
            "(connections never complete). Real internet is never available. Files the sample dropped, and PEs rebuilt "
            "from memory dumps, come back as `new_files`: use switch_target to analyze one."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "duration_seconds": {"type": "integer", "minimum": 15, "maximum": 300},
                "args": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
                "network": {"type": "string", "enum": ["none", "simulated"]},
                "dump_new_processes": {"type": "boolean", "description": "Full memory dump of up to 5 new processes, the sample's own first. Unpacked or injected PEs are rebuilt from the dumps as new files. Use for packed samples."},
                "hypothesis": {"type": "string", "description": "What you expect to observe and why."},
            },
            "required": ["duration_seconds", "network", "hypothesis"],
        },
    },
    {
        "name": "query_dynamic_events",
        "description": "Filter the full Sysmon event log from a previous run_dynamic call (by run number). Event IDs: 1 proc create, 3 net conn, 7 image load, 8 remote thread, 10 proc access, 11 file create, 13 reg set, 22 DNS.",
        "input_schema": {
            "type": "object",
            "properties": {
                "dynamic_run": {"type": "integer", "minimum": 1},
                "event_ids": {"type": "array", "items": {"type": "integer"}},
                "contains": {"type": "string"},
            },
            "required": ["dynamic_run"],
        },
    },
    {
        "name": "finish",
        "description": "End the analysis with a final verdict and report.",
        "input_schema": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string", "enum": ["malicious", "suspicious", "benign", "inconclusive"]},
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "family": {"type": "string"},
                "summary": {"type": "string"},
                "attack_techniques": {"type": "array", "items": {"type": "string"}},
                "iocs": {"type": "object", "additionalProperties": {"type": "array", "items": {"type": "string"}}},
                "evidence": {"type": "array", "items": {"type": "string"}, "description": "Key observations backing the verdict."},
            },
            "required": ["verdict", "confidence", "summary", "evidence"],
        },
    },
]

TOOL_NAMES = {t["name"] for t in TOOLS}
DYNAMIC_TOOLS = {"run_dynamic", "query_dynamic_events"}


def tools_for(sandbox_available: bool) -> list[dict]:
    """The catalog offered to the agent: dynamic tools are only offered when a sandbox can run them."""
    return TOOLS if sandbox_available else [t for t in TOOLS if t["name"] not in DYNAMIC_TOOLS]


def summarize_dynamic(report: dict) -> dict:
    """Compress raw guest telemetry into something an LLM can reason over."""
    if "skipped" in report or "error" in report:
        return report
    ev = report.get("sysmon_events", [])
    by_id = Counter(e["id"] for e in ev)

    def uniq(ids, key, n=40):
        return sorted({e[key] for e in ev if e["id"] in ids and key in e})[:n]

    return {
        "launch": report.get("launch"),
        "event_counts_by_id": dict(by_id),
        "processes_created": [f'{e.get("ParentImage")} -> {e.get("CommandLine")}' for e in ev if e["id"] == 1][:40],
        "files_created": uniq({11}, "TargetFilename"),
        "registry_set": [f'{e.get("TargetObject")} = {e.get("Details")}' for e in ev if e["id"] == 13][:40],
        "dns_queries": uniq({22}, "QueryName"),
        "network": sorted({f'{e.get("DestinationIp")}:{e.get("DestinationPort")}' for e in ev if e["id"] == 3})[:40],
        "remote_threads_or_access": [f'{e.get("Image")} -> {e.get("TargetImage")}' for e in ev if e["id"] in (8, 10)][:30],
        "artifacts": report.get("artifacts", []),
        **{k: [str(m)[:300] if not isinstance(m, dict) else {x: str(m.get(x))[-200:] for x in ("path", "name", "reason") if x in m}
               for m in report[k][:10]] for k in ("drops_not_collected", "artifacts_not_collected")
           if isinstance(report.get(k), list) and report[k]},
        **_network_capture(report),
    }


def _lists_in(obj, path: str = "") -> list[tuple[str, list]]:
    """Every list inside nested dicts and lists, with a dotted path naming where it is."""
    out = [(path, obj)] if isinstance(obj, list) else []
    items = obj.items() if isinstance(obj, dict) else ((None, v) for v in obj)
    for key, value in items:
        if isinstance(value, (dict, list)):
            out += _lists_in(value, path if key is None else f"{path}.{key}".lstrip("."))
    return out


def _cut_strings(obj, limit: int):
    if isinstance(obj, str):
        return obj if len(obj) <= limit else f"{obj[:limit]}...[+{len(obj) - limit} chars]"
    if isinstance(obj, dict):
        return {k: _cut_strings(v, limit) for k, v in obj.items()}
    return [_cut_strings(v, limit) for v in obj] if isinstance(obj, list) else obj


def fit_output(result: dict, limit: int) -> dict:
    """Shrink a result to `limit` chars of JSON by thinning whichever list is biggest, so a busy section can't push
    the ones after it past the final clip. `omitted_to_fit` counts the dropped entries per list."""
    def size(obj) -> int:
        return len(json.dumps(obj, default=str))

    if size(result) <= limit:
        return result
    result = _cut_strings(result, 500)
    omitted = Counter()
    while size(result) + size(omitted) + 30 > limit:
        path, biggest = max(((p, x) for p, x in _lists_in(result) if len(x) > 1), key=lambda c: size(c[1]),
                            default=(None, None))
        if biggest is None:
            break
        drop = max(1, len(biggest) // 4)
        del biggest[-drop:]
        omitted[path] += drop
    return {**result, "omitted_to_fit": dict(omitted)} if omitted else result


def _network_capture(report: dict) -> dict:
    out = {k: report[k] for k in ("pcap", "fake_dns") if k in report}
    sent_to_us = (report.get("pcap") or {}).get("dns_servers_asked", {}).get(config.FAKEDNS_BIND)
    answered = (report.get("fake_dns") or {}).get("queries")
    if sent_to_us and answered == []:
        out["fake_dns_note"] = ("The capture shows DNS queries but the fake DNS answered none of them. The host "
                                "firewall is probably dropping inbound UDP 53 on the host-only adapter.")
    return out


def compact_tree(nodes: list[dict], node_triage: dict[str, dict]) -> list[dict]:
    out = []
    for n in nodes:
        t = node_triage.get(n["id"], {})
        out.append({k: v for k, v in {
            "id": n["id"], "name": n["name"], "type": n["type"], "size": n["size"], "depth": n["depth"],
            "parent": n["parent"], "sha256": n["sha256"], "entropy": t.get("entropy"), "yara": t.get("yara") or None,
            "duplicate_of": n["duplicate_of"], "unpacked_via": n["method"], "notes": n["notes"] or None, "origin": n.get("origin"),
        }.items() if v is not None})
    return out


def _shorten(node: dict) -> dict:
    """Bound the sample-controlled text in a compact_tree() entry. The end of a path says more than its start."""
    out = {**node, "name": node["name"][-160:]}
    if "notes" in out:
        out["notes"] = [x[:200] for x in out["notes"][:5]]
    return out


class ToolExecutor:
    def __init__(self, run: Run, ghidra: Ghidra, sandbox: Sandbox, all_strings: list[str],
                 nodes: list[dict], node_triage: dict[str, dict], target: dict):
        self.run = run
        self.ghidra = ghidra
        self.sandbox = sandbox
        self.all_strings = all_strings
        self.nodes = {n["id"]: n for n in nodes}
        self.node_triage = node_triage
        self.target = target
        self.dynamic_reports: list[dict] = []
        self.unpack_budget = Budget()  # shared by everything unpacked from detonations in this run
        self.final: dict | None = None

    def execute(self, name: str, params: dict) -> dict:
        if name not in TOOL_NAMES:
            return {"error": f"unknown tool {name}"}
        try:
            result = getattr(self, f"_{name}")(**params)
        except TypeError as e:
            result = {"error": f"bad parameters: {e}"}
        except Exception as e:  # tool failures are reported back to the agent, not raised
            result = {"error": f"{type(e).__name__}: {e}"}
        self.run.log_action(name, params, result)
        return result

    def _list_extracted(self, offset: int = 0) -> dict:
        offset = max(0, int(offset))
        entries = [_shorten(n) for n in compact_tree(list(self.nodes.values()), self.node_triage)]
        page, room = [], config.MAX_TOOL_OUTPUT_CHARS - 200
        for entry in entries[offset:]:
            room -= len(json.dumps(entry)) + 2
            if room < 0 and page:
                break
            page.append(entry)
        out = {"current_target": self.target["id"], "total": len(entries), "nodes": page}
        if offset + len(page) < len(entries):
            out["next_offset"] = offset + len(page)
        return out

    def _add_new_files(self, run_number: int, report: dict, out_dir: Path) -> dict:
        """Turn dropped files and memory dumps from a detonation into nodes. Everything in `report` is written by
        the guest, which the sample may control, so only expected artifact names are used and paths are never."""
        files = []
        listed = report.get("dropped_files")
        for i, drop in enumerate((listed if isinstance(listed, list) else [])[:DROPS_MAX], 1):
            artifact = drop.get("artifact") if isinstance(drop, dict) else None
            if not isinstance(artifact, str) or not _DROP_ARTIFACT.fullmatch(artifact):
                continue
            src, path = out_dir / artifact, str(drop.get("path") or "")
            # Beside out_dir, like the pcap, so no artifact name can collide with it.
            dest = out_dir.with_name(f"{out_dir.name}_dropped") / str(i) / safe_name(path)
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                src.replace(dest)
            except OSError:  # listed but not collected, or listed twice
                continue
            origin = f"dropped in dynamic run {run_number} by {str(drop.get('image') or 'unknown')[-120:]}"
            if not drop.get("from_sample"):
                origin += " (a process not linked to the sample)"
            files.append((dest, path[-300:] or artifact, origin))
        procs = report.get("new_processes")
        names = {str(p.get("ProcessId")): str(p.get("Name"))[:80]
                 for p in (procs if isinstance(procs, list) else []) if isinstance(p, dict)}
        for path in sorted(out_dir.iterdir()):
            if m := _DUMP_ARTIFACT.fullmatch(path.name):
                files.append((path, f"{path.name} ({names.get(m[1], 'unknown process')})",
                              f"memory dump from dynamic run {run_number}"))
        if not files:
            return {}

        new = extend_tree(list(self.nodes.values()), self.target["id"], files, self.run.run_dir / "extracted",
                          self.unpack_budget)
        for node in new:
            if not node["duplicate_of"]:
                try:
                    self.node_triage[node["id"]], _ = triage(Path(node["path"]), config.YARA_RULES_DIR)
                except Exception as e:  # one hostile file must not cost the rest of the results
                    node["notes"].append(f"triage failed: {type(e).__name__}: {e}")
            self.nodes[node["id"]] = node
        self.run.save("unpack", list(self.nodes.values()))

        # Code first, then dumps and containers. Copies of known files and background Windows activity go last.
        def rank(n):
            return (bool(n["duplicate_of"]), "not linked to the sample" in (n["origin"] or ""),
                    n["type"] not in ("pe", "script"), n["type"] == "unknown")

        shown = [_shorten(n) for n in compact_tree(sorted(new, key=rank)[:NEW_FILES_MAX], self.node_triage)]
        for entry in shown:
            for key in ("sha256", "depth", "unpacked_via"):
                entry.pop(key, None)
        out = {"new_files": shown}
        if len(new) > len(shown):
            out["new_files_omitted"] = len(new) - len(shown)  # list_extracted has them all
        return out

    def _switch_target(self, node_id: str) -> dict:
        node = self.nodes.get(node_id)
        if node is None:
            return {"error": f"unknown node {node_id}"}
        if node["duplicate_of"]:
            return {"error": f"{node_id} is identical to {node['duplicate_of']}; switch to that instead"}
        path = Path(node["path"])
        triage_report, strs = triage(path, config.YARA_RULES_DIR)
        self.ghidra = Ghidra(path, self.run.run_dir / "ghidra" / node_id)
        static_report = run_static(path, self.ghidra)
        floss = [x for v in static_report["floss"].values() if isinstance(v, list) for x in v if x]
        self.all_strings = strs + floss
        self.run.sample = path
        self.target = node
        self.run.save(f"triage_{node_id}", triage_report)
        self.run.save(f"static_{node_id}", static_report)
        return {"target": node_id, "name": node["name"], "triage": triage_report, "static": static_report}

    def _decompile_function(self, target: str) -> dict:
        return self.ghidra.decompile(target)

    def _xrefs(self, target: str) -> dict:
        return self.ghidra.xrefs(target)

    def _search_strings(self, pattern: str) -> dict:
        rx = re.compile(pattern, re.I)
        if self.target["type"] == "minidump":
            return search_file_strings(Path(self.target["path"]), rx)
        return {"matches": [s for s in self.all_strings if rx.search(s)][:100]}

    def _read_file(self, offset: int = 0, length: int = 4000) -> dict:
        path = Path(self.target["path"])
        size = path.stat().st_size
        offset = max(0, int(offset))
        length = max(1, min(READ_MAX_BYTES, int(length)))
        with path.open("rb") as f:
            f.seek(offset)
            data = f.read(length)
        result = {"target": self.target["id"], "name": self.target["name"], "size": size, "offset": offset}
        if _looks_text(data):
            result.update(encoding="text", content=_decode_text(data))
        else:
            data = data[:HEX_MAX_BYTES]
            result.update(encoding="hex", content=_hexdump(data, offset))
        result.update(returned_bytes=len(data), eof=offset + len(data) >= size)
        return result

    def _run_dynamic(self, duration_seconds: int, network: str, hypothesis: str,
                     args: list[str] | None = None, dump_new_processes: bool = False) -> dict:
        if not self.sandbox.available:
            return {"error": "dynamic analysis is unavailable: no sandbox VM is configured"}
        duration_seconds = max(15, min(300, int(duration_seconds)))
        if network not in ("none", "simulated"):
            return {"error": "network must be 'none' or 'simulated'"}
        if self.target["type"] not in WINDOWS_RUNNABLE:
            return {"error": f"current target is type '{self.target['type']}'; the sandbox only has a Windows "
                             "guest. Analyze it statically, or switch_target to a Windows-runnable file."}
        remaining = config.MAX_DYNAMIC_SECONDS_TOTAL - self.run.dynamic_seconds_used
        if duration_seconds > remaining:
            return {"error": f"dynamic budget exhausted ({remaining}s left)"}
        self.run.dynamic_seconds_used += duration_seconds
        n = len(self.dynamic_reports) + 1
        out_dir = self.run.run_dir / "artifacts" / f"dynamic{n}"
        out_dir.mkdir(parents=True, exist_ok=True)
        raw = self.sandbox.detonate(self.run.sample, duration_seconds, args or [], network, out_dir,
                                    dump=dump_new_processes)
        self.dynamic_reports.append(raw)
        self.run.save(f"dynamic{n}_raw", raw)
        return fit_output({"dynamic_run": n, **self._add_new_files(n, raw, out_dir), **summarize_dynamic(raw)},
                          config.MAX_TOOL_OUTPUT_CHARS)

    def _query_dynamic_events(self, dynamic_run: int, event_ids: list[int] | None = None,
                              contains: str | None = None) -> dict:
        if not 1 <= dynamic_run <= len(self.dynamic_reports):
            return {"error": "no such dynamic run"}
        ev = self.dynamic_reports[dynamic_run - 1].get("sysmon_events", [])
        if event_ids:
            ev = [e for e in ev if e["id"] in event_ids]
        if contains:
            ev = [e for e in ev if contains.lower() in json.dumps(e).lower()]
        return {"count": len(ev), "events": ev[:80]}

    def _finish(self, **report) -> dict:
        self.final = report
        return {"ok": True}
