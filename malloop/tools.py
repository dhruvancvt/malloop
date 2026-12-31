"""The fixed action catalog. The agent can ONLY request these; each is validated and executed deterministically."""
import json
import re
from collections import Counter
from pathlib import Path

from . import config
from .brief import compact_exports
from .evidence import Run
from .sandbox import Sandbox
from .static_analysis import Ghidra, run_static
from .triage import triage

READ_MAX_BYTES = 8000
HEX_MAX_BYTES = 1024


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
        "description": "Regex search over all extracted strings (static + FLOSS-decoded). Returns up to 100 matches.",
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
        "description": "List every file recursively unpacked from the submitted container (zip/dmg/...), with type, size, entropy, YARA hits and unpack notes. Node ids are used by switch_target.",
        "input_schema": {"type": "object", "properties": {}},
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
            "(connections never complete). Real internet is never available."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "duration_seconds": {"type": "integer", "minimum": 15, "maximum": 300},
                "args": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
                "export": {
                    "type": "string",
                    "description": (
                        "DLL targets only: the export to call through rundll32, as a name or '#ordinal' from the "
                        "`exports` list. `args` are passed to it as its command line. Omit it to only load the DLL, "
                        "which runs DllMain and nothing else."
                    ),
                },
                "network": {"type": "string", "enum": ["none", "simulated"]},
                "dump_new_processes": {"type": "boolean", "description": "Full memory dump of up to 5 spawned processes (for unpacked payloads)."},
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
        **({"export_note": report["export_note"]} if "export_note" in report else {}),
        "event_counts_by_id": dict(by_id),
        "processes_created": [f'{e.get("ParentImage")} -> {e.get("CommandLine")}' for e in ev if e["id"] == 1][:40],
        "files_created": uniq({11}, "TargetFilename"),
        "registry_set": [f'{e.get("TargetObject")} = {e.get("Details")}' for e in ev if e["id"] == 13][:40],
        "dns_queries": uniq({22}, "QueryName"),
        "network": sorted({f'{e.get("DestinationIp")}:{e.get("DestinationPort")}' for e in ev if e["id"] == 3})[:40],
        "remote_threads_or_access": [f'{e.get("Image")} -> {e.get("TargetImage")}' for e in ev if e["id"] in (8, 10)][:30],
        "artifacts": report.get("artifacts", []),
        **_network_capture(report),
    }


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
            "duplicate_of": n["duplicate_of"], "unpacked_via": n["method"], "notes": n["notes"] or None,
        }.items() if v is not None})
    return out


# Names rundll32's own command-line parser reads as one token. Any other export is called by ordinal.
RUNDLL32_SAFE_NAME = re.compile(r"[A-Za-z0-9_?@$.]{1,200}")


def resolve_export(pe: dict, export: str) -> tuple[str | None, dict | None]:
    """Match the agent's choice against the target's real export table: (rundll32 entry point, None) or (None, error).
    Only a safe name or '#ordinal' from that table is ever returned, never the agent's own text."""
    if not pe.get("is_dll"):
        return None, {"error": "export applies only to DLLs, and the current target is not a DLL (or its PE headers "
                               "could not be parsed). Retry without export."}
    exports = pe.get("exports") or []
    ordinal = re.fullmatch(r"#([0-9]{1,5})", str(export))
    match = next((e for e in exports if (e["ordinal"] == int(ordinal[1]) if ordinal else e["name"] == export)), None)
    if match is None:
        return None, {"error": f"the current target has no export {str(export)[:100]!r}. Use a name or '#ordinal' "
                               "from its exports.", "exports": compact_exports(exports)}
    if match.get("forwarder"):
        return None, {"error": f"that export is forwarded to {match['forwarder'][:200]}, so calling it runs no code "
                               "from this DLL", "exports": compact_exports(exports)}
    if not ordinal and RUNDLL32_SAFE_NAME.fullmatch(match["name"]):
        return match["name"], None
    return f"#{match['ordinal']}", None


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

    def _list_extracted(self) -> dict:
        return {"current_target": self.target["id"],
                "nodes": compact_tree(list(self.nodes.values()), self.node_triage)}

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
        exports = triage_report.get("pe", {}).get("exports")
        # First, because the model's copy of this result is clipped from the end and import tables are long.
        return {"target": node_id, "name": node["name"],
                **({"exports": compact_exports(exports)} if exports else {}),
                "triage": triage_report, "static": static_report}

    def _decompile_function(self, target: str) -> dict:
        return self.ghidra.decompile(target)

    def _xrefs(self, target: str) -> dict:
        return self.ghidra.xrefs(target)

    def _search_strings(self, pattern: str) -> dict:
        rx = re.compile(pattern, re.I)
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
                     args: list[str] | None = None, dump_new_processes: bool = False,
                     export: str | None = None) -> dict:
        if not self.sandbox.available:
            return {"error": "dynamic analysis is unavailable: no sandbox VM is configured"}
        duration_seconds = max(15, min(300, int(duration_seconds)))
        if network not in ("none", "simulated"):
            return {"error": "network must be 'none' or 'simulated'"}
        if self.target["type"] not in WINDOWS_RUNNABLE:
            return {"error": f"current target is type '{self.target['type']}'; the sandbox only has a Windows "
                             "guest. Analyze it statically, or switch_target to a Windows-runnable file."}
        pe = self.node_triage.get(self.target["id"], {}).get("pe", {})
        if export is not None:
            export, error = resolve_export(pe, export)
            if error:
                return error
        elif pe.get("is_dll"):
            # Said explicitly because the guest goes by extension, and would run a DLL named by hash as an EXE.
            export = "DllMain"
        remaining = config.MAX_DYNAMIC_SECONDS_TOTAL - self.run.dynamic_seconds_used
        if duration_seconds > remaining:
            return {"error": f"dynamic budget exhausted ({remaining}s left)"}
        self.run.dynamic_seconds_used += duration_seconds
        n = len(self.dynamic_reports) + 1
        out_dir = self.run.run_dir / "artifacts" / f"dynamic{n}"
        out_dir.mkdir(parents=True, exist_ok=True)
        raw = self.sandbox.detonate(self.run.sample, duration_seconds, args or [], network, out_dir,
                                    dump=dump_new_processes, export=export)
        self.dynamic_reports.append(raw)
        self.run.save(f"dynamic{n}_raw", raw)
        return {"dynamic_run": n, **summarize_dynamic(raw)}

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
