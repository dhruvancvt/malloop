"""Runs INSIDE the Windows analysis VM (stdlib only, Python 3.10+). Bake it into the clean snapshot.

Telemetry sources (install in the guest before snapshotting):
  - Sysmon with a verbose config (e.g. SwiftOnSecurity or olafhartong/sysmon-modular)
  - Optional: Procmon (procmon.exe on PATH) for file/registry detail
  - Optional: FakeNet-NG for simulated network services

Start at boot:  python guest_agent.py --token <MALLOOP_GUEST_TOKEN> --host 0.0.0.0 --port 8765
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PureWindowsPath

WORK = Path(os.environ.get("MALLOOP_GUEST_WORK", r"C:\malloop"))
SAMPLE_DIR = WORK / "sample"
OUT_DIR = WORK / "out"
# Dropped files copied out of the guest after a run
DROP_MAX_FILES = 40
DROP_MAX_FILE_BYTES = 64 * 1024**2
DROP_MAX_TOTAL_BYTES = 256 * 1024**2
DROP_MAX_SECONDS = 45
RUNNABLE = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".msi", ".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe",
            ".wsf", ".hta", ".bat", ".cmd", ".lnk", ".zip", ".7z", ".rar", ".jar", ".dat", ".bin", ".tmp"}
TOKEN = ""
state = {"sample": None}


def ps(script: str, timeout: int = 120) -> str:
    return subprocess.run(["powershell", "-NoProfile", "-Command", script],
                          capture_output=True, text=True, timeout=timeout, errors="replace").stdout


def snapshot_processes() -> dict:
    out = ps("Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json")
    try:
        return {p["ProcessId"]: p for p in json.loads(out or "[]")}
    except json.JSONDecodeError:
        return {}


def sysmon_events(since_iso: str) -> list[dict]:
    script = (
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; "
        f"StartTime=[datetime]'{since_iso}'}} -ErrorAction SilentlyContinue | "
        "Select-Object -First 3000 Id,TimeCreated,Message | ConvertTo-Json -Depth 2"
    )
    try:
        events = json.loads(ps(script, timeout=180) or "[]")
    except json.JSONDecodeError:
        return []
    events = events if isinstance(events, list) else [events]
    parsed = []
    for e in events:
        fields = {}
        for line in (e.get("Message") or "").splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                fields[k.strip()] = v.strip()
        parsed.append({"id": e.get("Id"), **{k: fields[k] for k in (
            "Image", "CommandLine", "ParentImage", "TargetFilename", "TargetObject", "Details",
            "DestinationIp", "DestinationPort", "DestinationHostname", "QueryName", "TargetImage",
            "ImageLoaded") if k in fields}})
    return parsed


def collect_drops(events: list[dict], sample: str) -> tuple[list[dict], list[dict]]:
    """Copy files created during the run (Sysmon event 11) into OUT_DIR under neutral names.

    Files written by the sample or its child processes go first, runnable types ahead of the rest, so background
    Windows activity or a flood of junk files can't use up the limits. Returns (collected, not collected).
    """
    ours = {sample.lower()}
    # Matched on the folder, not the file: a DLL whose name rundll32 can't parse is launched from a renamed copy.
    folder = PureWindowsPath(sample).parent
    ours |= {e["Image"].lower() for e in events
             if e["id"] == 1 and "Image" in e and f"{folder}\\".lower() in e.get("CommandLine", "").lower()}
    starts = [(e["ParentImage"].lower(), e["Image"].lower()) for e in events
              if e["id"] == 1 and "Image" in e and "ParentImage" in e]
    grew = True
    while grew:
        new = {image for parent, image in starts if parent in ours} - ours
        ours |= new
        grew = bool(new)

    writers = {}
    for e in events:
        path = e.get("TargetFilename", "")
        # UNC paths could hang on the network. PowerShell writes the policy test file each time it starts.
        if e["id"] != 11 or not path or path.startswith("\\\\") or "__PSScriptPolicyTest_" in path:
            continue
        if path.lower() == sample.lower() or Path(path).parent == OUT_DIR:
            continue
        image = e.get("Image", "")
        if PureWindowsPath(path).parent == folder and image.lower() == sys.executable.lower():
            continue  # written by this agent: the upload, or a renamed copy of it
        known = writers.get(path)
        if known is None or (image.lower() in ours and known.lower() not in ours):
            writers[path] = image

    def rank(item):
        return item[1].lower() not in ours, PureWindowsPath(item[0]).suffix.lower() not in RUNNABLE

    got, missed, total = [], [], 0
    deadline = time.monotonic() + DROP_MAX_SECONDS
    for path, image in sorted(writers.items(), key=rank):
        reason = None
        dest = OUT_DIR / f"drop{len(got) + 1:02}.bin"
        try:
            if len(got) >= DROP_MAX_FILES:
                reason = f"file limit ({DROP_MAX_FILES}) reached"
            elif time.monotonic() > deadline:
                reason = "ran out of collection time"
            elif Path(path).is_dir():  # Sysmon logs folder creation as event 11 too
                continue
            elif not Path(path).is_file():
                reason = "no longer on disk"
            else:
                with open(path, "rb") as f:
                    data = f.read(DROP_MAX_FILE_BYTES + 1)
                if len(data) > DROP_MAX_FILE_BYTES:
                    reason = f"larger than {DROP_MAX_FILE_BYTES} bytes"
                elif total + len(data) > DROP_MAX_TOTAL_BYTES:
                    reason = f"total size limit ({DROP_MAX_TOTAL_BYTES} bytes) reached"
                else:
                    dest.write_bytes(data)
                    total += len(data)
        except (OSError, ValueError) as e:  # locked by another process, or an impossible path
            reason = f"unreadable: {e}"
        if reason is None:
            got.append({"artifact": dest.name, "path": path, "image": image, "from_sample": image.lower() in ours})
        elif len(missed) < 50:
            missed.append({"path": path, "reason": reason})
    return got, missed


def dump_order(processes: dict, before: dict, root: int | None) -> list[int]:
    """New processes to dump: the sample and its descendants first, then anything else that appeared."""
    tree, seen = [root] if root in processes else [], {root}
    grew = True
    while grew:
        new = [pid for pid, p in processes.items() if p.get("ParentProcessId") in seen and pid not in seen]
        tree += new
        seen.update(new)
        grew = bool(new)
    tree = [pid for pid in tree if pid not in before]
    return tree + [pid for pid in processes if pid not in before and pid not in tree]


def run_sample(duration: int, args: list[str], network: str, dump: bool = False) -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sample = state["sample"]
    if not sample:
        return {"error": "no sample uploaded"}

    fakenet = None
    if network == "simulated" and shutil.which("fakenet"):
        fakenet = subprocess.Popen(["fakenet", "-l", str(OUT_DIR / "fakenet.log")], cwd=str(OUT_DIR))
        time.sleep(5)

    procmon = shutil.which("procmon")
    pml = OUT_DIR / "procmon.pml"
    if procmon:
        subprocess.Popen([procmon, "/AcceptEula", "/Quiet", "/Minimized", "/BackingFile", str(pml)])
        time.sleep(3)

    before = snapshot_processes()
    start_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    ext = sample.suffix.lower()
    launcher = {
        ".dll": ["rundll32.exe", f"{sample},DllMain"],
        ".ps1": ["powershell", "-ExecutionPolicy", "Bypass", "-File", str(sample)],
        ".js": ["wscript.exe", str(sample)], ".vbs": ["wscript.exe", str(sample)],
        ".msi": ["msiexec", "/i", str(sample), "/qn"],
    }.get(ext, [str(sample)])
    try:
        proc = subprocess.Popen(launcher + list(args), cwd=str(SAMPLE_DIR))
        launch = {"pid": proc.pid, "cmd": launcher + list(args)}
    except OSError as e:
        launch = {"error": str(e)}

    time.sleep(duration)
    after = snapshot_processes()
    if dump:
        for pid in dump_order(after, before, launch.get("pid"))[:5]:
            dump_process(pid)

    if procmon:
        subprocess.run([procmon, "/Terminate"], timeout=60)
    if fakenet:
        fakenet.terminate()

    screenshot = OUT_DIR / "screen.png"
    ps("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
       "$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds;"
       "$bmp=New-Object Drawing.Bitmap $b.Width,$b.Height;"
       "[Drawing.Graphics]::FromImage($bmp).CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size);"
       f"$bmp.Save('{screenshot}')")

    events = sysmon_events(start_iso)
    (OUT_DIR / "sysmon.json").write_text(json.dumps(events), encoding="utf-8")
    new_procs = [p for pid, p in after.items() if pid not in before]
    dropped, missed = collect_drops(events, str(sample))
    # Smallest first, so a huge memory dump can't use up the host's limit before the telemetry is copied.
    artifacts = [p.name for p in sorted((p for p in OUT_DIR.iterdir() if p.is_file()), key=lambda p: p.stat().st_size)]
    return {"launch": launch, "duration": duration, "network": network,
            "new_processes": new_procs, "sysmon_event_count": len(events),
            "sysmon_events": events, "artifacts": artifacts,
            "dropped_files": dropped, "drops_not_collected": missed}


def dump_process(pid: int) -> dict:
    procdump = shutil.which("procdump") or shutil.which("procdump64")
    if not procdump:
        return {"error": "procdump not installed in guest"}
    out = OUT_DIR / f"pid{pid}.dmp"
    # ProcDump replaces "PID" in the output name with the process id, ignoring case, so asking for pid1592.dmp
    # writes 15921592.dmp. The host only accepts pid<digits>.dmp: dump under another name, then rename.
    written = OUT_DIR / f"mem{pid}.dmp"
    subprocess.run([procdump, "-accepteula", "-ma", str(pid), str(written)], timeout=180)
    if not written.exists():
        return {"error": "dump failed"}
    written.replace(out)
    return {"artifacts": [out.name]}


class Handler(BaseHTTPRequestHandler):
    def _auth(self) -> bool:
        if self.headers.get("X-Malloop-Token") != TOKEN:
            self.send_error(403)
            return False
        return True

    def _json(self, obj, code=200):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._auth():
            return
        if self.path == "/health":
            return self._json({"ok": True})
        if self.path.startswith("/artifact/"):
            # Matched against what is there, so no path is ever built from the request.
            wanted = Path(self.path.split("/artifact/", 1)[1]).name
            f = next((p for p in OUT_DIR.glob("*") if p.name == wanted and p.is_file()), None)
            if f is None:
                return self.send_error(404)
            with f.open("rb") as src:  # streamed: full memory dumps can be hundreds of MB
                self.send_response(200)
                self.send_header("Content-Length", str(os.fstat(src.fileno()).st_size))
                self.end_headers()
                shutil.copyfileobj(src, self.wfile, 1 << 20)
            return
        self.send_error(404)

    def do_POST(self):
        # Drain the request body first so a rejected upload still gets a clean response (no socket reset).
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        if not self._auth():
            return
        if self.path == "/sample":
            # Minimal multipart parsing: single file field
            boundary = self.headers["Content-Type"].split("boundary=")[1].encode()
            part = body.split(b"--" + boundary)[1]
            header, content = part.split(b"\r\n\r\n", 1)
            name = header.split(b'filename="')[1].split(b'"')[0].decode()
            SAMPLE_DIR.mkdir(parents=True, exist_ok=True)
            dest = SAMPLE_DIR / Path(name).name
            dest.write_bytes(content.rsplit(b"\r\n", 1)[0])
            state["sample"] = dest
            return self._json({"stored": str(dest)})
        req = json.loads(body or b"{}")
        if self.path == "/run":
            return self._json(run_sample(int(req["duration"]), req.get("args", []), req.get("network", "none"),
                                             bool(req.get("dump", False))))
        self.send_error(404)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    TOKEN = a.token
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()
