"""Central configuration. Override any value with an environment variable of the same name."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _ports(name: str, default: str) -> list[int]:
    return [int(p) for p in _env(name, default).split(",") if p.strip()]


RUNS_DIR = Path(_env("MALLOOP_RUNS_DIR", str(ROOT / "runs")))

# Web viewer: read-only local browser for runs/<id>/ reports. Loopback-only by default — run reports
# contain real IOCs (C2 hosts, ransom notes, etc), so don't bind this beyond 127.0.0.1 without adding auth.
VIEWER_HOST = _env("MALLOOP_VIEWER_HOST", "127.0.0.1")
VIEWER_PORT = int(_env("MALLOOP_VIEWER_PORT", "8787"))

# Agent
MODEL = _env("MALLOOP_MODEL", "claude-opus-5-5")
MAX_ITERATIONS = int(_env("MALLOOP_MAX_ITERATIONS", "12"))
MAX_DYNAMIC_SECONDS_TOTAL = int(_env("MALLOOP_MAX_DYNAMIC_SECONDS", "600"))
MAX_TOOL_OUTPUT_CHARS = int(_env("MALLOOP_MAX_TOOL_OUTPUT_CHARS", "12000"))
MAX_INITIAL_EVIDENCE_CHARS = int(_env("MALLOOP_MAX_INITIAL_EVIDENCE_CHARS", "60000"))

# Static tooling (leave blank to skip that tool)
GHIDRA_HEADLESS = _env("GHIDRA_HEADLESS", "")  # e.g. C:\ghidra\support\analyzeHeadless.bat
CAPA_BIN = _env("CAPA_BIN", "capa")
FLOSS_BIN = _env("FLOSS_BIN", "floss")
YARA_RULES_DIR = Path(_env("MALLOOP_YARA_DIR", str(ROOT / "rules")))
GHIDRA_SCRIPTS_DIR = ROOT / "ghidra_scripts"
SEVEN_ZIP = _env("SEVEN_ZIP", "")  # optional; auto-detected on PATH / Program Files

# Static-analysis worker: run capa/FLOSS inside an isolated Linux VM (e.g. REMnux) over the host-only
# network instead of installing them on the host. Blank = run capa/FLOSS locally (or skip if absent).
STATIC_WORKER_URL = _env("MALLOOP_STATIC_WORKER_URL", "")  # e.g. http://192.168.56.20:8766
STATIC_WORKER_TOKEN = _env("MALLOOP_STATIC_WORKER_TOKEN", "change-me")
STATIC_WORKER_TIMEOUT = int(_env("MALLOOP_STATIC_WORKER_TIMEOUT", "1200"))

# Recursive unpacking limits (zip-bomb and resource guards)
UNPACK_MAX_DEPTH = int(_env("MALLOOP_UNPACK_MAX_DEPTH", "4"))
UNPACK_MAX_FILES = int(_env("MALLOOP_UNPACK_MAX_FILES", "1000"))
UNPACK_MAX_TOTAL_BYTES = int(_env("MALLOOP_UNPACK_MAX_TOTAL_BYTES", str(2 * 1024**3)))
UNPACK_MAX_FILE_BYTES = int(_env("MALLOOP_UNPACK_MAX_FILE_BYTES", str(512 * 1024**2)))
UNPACK_MAX_RATIO = int(_env("MALLOOP_UNPACK_MAX_RATIO", "250"))

# Sandbox
SANDBOX_BACKEND = _env("MALLOOP_SANDBOX", "virtualbox")  # virtualbox | hyperv | none
VM_NAME = _env("MALLOOP_VM_NAME", "malloop-win10")
VM_SNAPSHOT = _env("MALLOOP_VM_SNAPSHOT", "clean")
# The guest agent listens on a host-only network. Never bridge this VM to your LAN.
GUEST_URL = _env("MALLOOP_GUEST_URL", "http://192.168.56.10:8765")
GUEST_TOKEN = _env("MALLOOP_GUEST_TOKEN", "change-me")
VBOXMANAGE = _env("VBOXMANAGE", r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")

# Traffic capture during detonation (VirtualBox NIC trace), parsed on the host with these bounds.
PCAP_MAX_BYTES = int(_env("MALLOOP_PCAP_MAX_BYTES", str(64 * 1024**2)))
PCAP_MAX_PACKETS = int(_env("MALLOOP_PCAP_MAX_PACKETS", "200000"))
# Host-only address the fake DNS listens on during `simulated` runs. Blank disables it. Never a wildcard address.
FAKEDNS_BIND = _env("MALLOOP_FAKEDNS_BIND", "192.168.56.1")
FAKEDNS_PORT = int(_env("MALLOOP_FAKEDNS_PORT", "53"))
# TCP ports the fake services accept on, at the sinkhole addresses only. HTTP, TLS and raw protocols are told
# apart by content on the first list; the second greets the client as SMTP. Blank both to disable.
FAKE_SERVICE_PORTS = _ports("MALLOOP_FAKE_SERVICE_PORTS", "80,443,8000,8080,8443")
FAKE_SMTP_PORTS = _ports("MALLOOP_FAKE_SMTP_PORTS", "25,465,587")
# Space the captured requests may take in a run_dynamic result (the full records are in dynamicN_raw.json).
FAKE_SERVICES_MAX_CHARS = int(_env("MALLOOP_FAKE_SERVICES_MAX_CHARS", "5000"))
