"""usage: harness.py <malloop tree> <old guest tree> <check>...   Runs on the VM. Samples are the harmless ones here."""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

TREE, OLD = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
os.environ.update(MALLOOP_GUEST_URL="http://127.0.0.1:8765", MALLOOP_GUEST_TOKEN="vmtest", MALLOOP_RUNS_DIR=r"C:\vmtest\runs")
sys.path.insert(0, str(TREE))
from malloop import config  # noqa: E402
from malloop.evidence import Run  # noqa: E402
from malloop.sandbox.base import Sandbox  # noqa: E402
from malloop.tools import ToolExecutor, summarize_dynamic  # noqa: E402
from malloop.triage import triage  # noqa: E402

BIN = Path(r"C:\vmtest")
failures = []


class ThisVM(Sandbox):
    """The runner is the VM. A fresh guest agent process and empty folders stand in for the snapshot restore."""

    def __init__(self, guest: Path = TREE):
        self.guest, self.proc = guest, None

    def restore(self, capture=None):
        # rundll32 can outlive a run (error dialog); a real snapshot restore would remove it.
        subprocess.run(["taskkill", "/F", "/IM", "rundll32.exe"], capture_output=True)
        time.sleep(1)
        for d in ("sample", "out"):
            shutil.rmtree(rf"C:\malloop\{d}", ignore_errors=True)
        self.proc = subprocess.Popen([sys.executable, str(self.guest / "malloop/guest/guest_agent.py"),
                                      "--token", "vmtest", "--host", "127.0.0.1"])

    def poweroff(self):
        self.proc.kill()
        self.proc.wait()


def check(name, ok, seen):
    print(f"{'PASS' if ok else 'FAIL'}  {name}\n      {json.dumps(seen, default=str)[:1500]}", flush=True)
    if not ok:
        failures.append(name)


def injection():
    out = BIN / "inj"
    out.mkdir(exist_ok=True)
    report = ThisVM().detonate(BIN / "injector.exe", 8, [], "none", out)
    s = summarize_dynamic(report)
    raw = [e for e in report["sysmon_events"] if e["id"] in (8, 10) and "victim" in e.get("TargetImage", "")]
    print("      launch", report["launch"], "counts", s["event_counts_by_id"], flush=True)
    lines = [x for x in s["remote_threads_or_access"] if "victim" in x]
    good = [x for x in lines if x.lower().startswith(r"c:\malloop\sample\injector.exe -> ")]
    check("sysmon recorded the remote thread (8) and the process access (10)", {8, 10} <= {e["id"] for e in raw}, raw[:4])
    check("the summary names injector.exe as the source", bool(good) and not any(x.startswith("None") for x in lines), lines[:5])


def executor(sample: Path, sandbox):
    report, strings = triage(sample, config.YARA_RULES_DIR)
    node = {"id": "n0", "name": sample.name, "path": str(sample), "type": "pe", "duplicate_of": None}
    run = Run.create(config.RUNS_DIR, sample, f"{time.time_ns():064d}"[-64:])
    run.run_dir = run.run_dir.with_name(run.run_dir.name + str(time.time_ns()))
    (run.run_dir / "artifacts").mkdir(parents=True)
    return ToolExecutor(run, None, sandbox, strings, [node], {"n0": report}, node), report


def dll():
    src = BIN / "exports.dll"
    (BIN / "with space").mkdir(exist_ok=True)
    names = {"plain": src, "space": BIN / "with space" / "my sample.dll", "noext": BIN / "0123abcd"}
    for p in names.values():
        if p != src:
            shutil.copyfile(src, p)
    _, report = executor(src, ThisVM())
    print("      exports", report["pe"].get("exports"), flush=True)

    def go(title, want, sample="plain", guest=TREE, **params):
        ex, _ = executor(names[sample], ThisVM(guest))
        res = ex.execute("run_dynamic", {"duration_seconds": 15, "network": "none", "hypothesis": "vm test", **params})
        marker = ex.run.run_dir / "artifacts" / "dynamic1" / "marker.txt"
        lines = marker.read_text().splitlines() if marker.exists() else []
        check(title, want(lines, res), {"marker": lines, **{k: res.get(k) for k in ("launch", "export_note", "error") if k in res}})

    go("named export runs, with its arguments", lambda m, r: "StartW1|alpha beta" in m, export="StartW1", args=["alpha", "beta"])
    go("ordinal-only export runs", lambda m, r: any(x.startswith("Hidden|") for x in m), export="#7")
    go("export with an unusual name runs", lambda m, r: any(x.startswith("Odd|") for x in m), export="odd-name")
    go("no export only loads the DLL", lambda m, r: bool(m) and all(x.startswith("attach|") for x in m))
    go("file name with a space", lambda m, r: any(x.startswith("StartW1|") for x in m), sample="space", export="StartW1")
    go("file name without an extension", lambda m, r: any(x.startswith("StartW1|") for x in m), sample="noext", export="StartW1")
    go("unknown export is refused without running", lambda m, r: "error" in r and not m, export="Nope")
    go("older guest agent is flagged", lambda m, r: "was not called" in r.get("export_note", ""), guest=OLD, export="StartW1")


def network():
    out = BIN / "net"
    out.mkdir(exist_ok=True)
    report = ThisVM().detonate(BIN / "network.ps1", 30, [], "simulated", out)
    client = (out / "client.txt").read_text() if (out / "client.txt").exists() else "no client log"
    print("      client:", client.replace("\n", "; "), "\n      dns:", json.dumps(report.get("fake_dns"))[:600], flush=True)
    seen = json.dumps(report.get("fake_services"))
    check("HTTP request and body captured", "gate.php?id=42" in seen and "host=VM&user=test" in seen, seen)
    check("HTTPS request decrypted", "https://tls.malloop-test.example/checkin" in seen, client)
    check("SMTP login and mail captured over STARTTLS", all(x in seen for x in ("not-a-real-password", "pretend loot")), client)
    check("captured requests reach the agent's summary", "gate.php" in json.dumps(summarize_dynamic(report)), "")


for c in sys.argv[3:]:
    print(f"== {c}", flush=True)
    {"injection": injection, "dll": dll, "network": network}[c]()
print(f"{len(failures)} failed: {failures}")
sys.exit(bool(failures))
