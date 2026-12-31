"""Host <-> guest protocol tests.

Runs the real guest agent HTTP server on localhost and drives it with the real Sandbox.detonate().
Only the VM lifecycle (restore/poweroff) and the actual sample execution (run_sample) are stubbed,
so nothing is ever executed.
"""
import http.client
import re
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest
import requests
from test_pcap import build_pcap, dns_frame

from malloop import config
from malloop.guest import guest_agent
from malloop.sandbox.base import Sandbox

TOKEN = "test-token-123"
REAL_RUN_SAMPLE = guest_agent.run_sample  # the `guest` fixture replaces it
# Bytes that would trip naive multipart parsing: CRLFs, blank lines, and a fake boundary marker.
SAMPLE_BYTES = b"MZ\r\n\r\n--not-the-boundary\r\n\x00\xff" * 50 + b"\r\n"


class RecordingVM(Sandbox):
    """Stands in for a backend that captures: 'records' a pcap the way VirtualBox's NIC trace would."""

    def __init__(self):
        self.events = []
        self.capture = None

    def restore(self, capture=None):
        self.events.append("restore")
        self.capture = capture
        if capture is not None:
            capture.write_bytes(build_pcap([dns_frame("beacon.example.xyz")]))

    def poweroff(self):
        self.events.append("poweroff")


@pytest.fixture
def guest(tmp_path, monkeypatch):
    work = tmp_path / "guest"
    monkeypatch.setattr(guest_agent, "TOKEN", TOKEN)
    monkeypatch.setattr(guest_agent, "SAMPLE_DIR", work / "sample")
    monkeypatch.setattr(guest_agent, "OUT_DIR", work / "out")
    monkeypatch.setitem(guest_agent.state, "sample", None)
    seen = {}

    def fake_run_sample(duration, args, network, dump=False):
        sample = guest_agent.state["sample"]
        seen.update(sample=sample, data=sample.read_bytes(), duration=duration, args=args, network=network, dump=dump)
        guest_agent.OUT_DIR.mkdir(parents=True, exist_ok=True)
        (guest_agent.OUT_DIR / "sysmon.json").write_text('[{"id": 22, "QueryName": "evil.example.xyz"}]')
        (guest_agent.OUT_DIR / "screen.png").write_bytes(b"\x89PNG fake")
        return {"launch": {"pid": 1}, "sysmon_events": [{"id": 22, "QueryName": "evil.example.xyz"}],
                "artifacts": ["sysmon.json", "screen.png"]}

    monkeypatch.setattr(guest_agent, "run_sample", fake_run_sample)
    server = ThreadingHTTPServer(("127.0.0.1", 0), guest_agent.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setattr(config, "GUEST_URL", url)
    monkeypatch.setattr(config, "GUEST_TOKEN", TOKEN)
    # Never bind the real host-only interface from a test.
    monkeypatch.setattr(config, "FAKEDNS_BIND", "127.0.0.1")
    monkeypatch.setattr(config, "FAKEDNS_PORT", 0)
    yield {"url": url, "port": server.server_address[1], "seen": seen, "work": work}
    server.shutdown()
    server.server_close()


def test_detonate_roundtrip(guest, tmp_path):
    sample = tmp_path / "dropper.exe"
    sample.write_bytes(SAMPLE_BYTES)
    out = tmp_path / "collected"
    out.mkdir()
    vm = RecordingVM()

    report = vm.detonate(sample, 45, ["--install"], "simulated", out, dump=True)

    assert vm.events == ["restore", "poweroff"]
    seen = guest["seen"]
    assert seen["data"] == SAMPLE_BYTES                      # multipart upload is byte-exact
    assert seen["sample"].name == "dropper.exe"
    assert (seen["duration"], seen["args"], seen["network"], seen["dump"]) == (45, ["--install"], "simulated", True)
    assert report["sysmon_events"][0]["QueryName"] == "evil.example.xyz"
    assert (out / "sysmon.json").read_text().startswith("[{")
    assert (out / "screen.png").read_bytes() == b"\x89PNG fake"
    # traffic captured by the backend is summarized, and `simulated` ran the fake DNS for the run
    assert vm.capture == tmp_path / "collected.pcap"
    assert report["pcap"]["dns_queries"] == [{"name": "beacon.example.xyz", "count": 1}]
    assert report["fake_dns"]["listening"].startswith("127.0.0.1:")


def test_no_fake_dns_without_simulated_network(guest, tmp_path):
    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    (tmp_path / "out").mkdir()
    report = RecordingVM().detonate(sample, 15, [], "none", tmp_path / "out")
    assert "fake_dns" not in report and "pcap" in report


def test_guest_artifact_cannot_overwrite_host_capture(guest, tmp_path, monkeypatch):
    """Artifact names come from the guest. One named like the capture must land inside out_dir, never on it."""
    def run_sample(duration, args, network, dump=False):
        guest_agent.OUT_DIR.mkdir(parents=True, exist_ok=True)
        (guest_agent.OUT_DIR / "out.pcap").write_bytes(b"forged by the sample")
        return {"artifacts": ["out.pcap", "../out.pcap"]}

    monkeypatch.setattr(guest_agent, "run_sample", run_sample)
    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    (tmp_path / "out").mkdir()
    report = RecordingVM().detonate(sample, 15, [], "none", tmp_path / "out")
    assert (tmp_path / "out.pcap").read_bytes().startswith(b"\xd4\xc3\xb2\xa1")
    assert report["pcap"]["dns_queries"] == [{"name": "beacon.example.xyz", "count": 1}]
    assert (tmp_path / "out" / "out.pcap").read_bytes() == b"forged by the sample"


def test_vm_powered_off_even_when_guest_fails(guest, tmp_path, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("guest crashed mid-run")

    monkeypatch.setattr(guest_agent, "run_sample", boom)
    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    (tmp_path / "out").mkdir()
    vm = RecordingVM()
    with pytest.raises(requests.RequestException):
        vm.detonate(sample, 15, [], "simulated", tmp_path / "out")
    assert vm.events == ["restore", "poweroff"]


def test_rejects_bad_token(guest):
    for token in ("wrong", ""):
        r = requests.get(guest["url"] + "/health", headers={"X-Malloop-Token": token}, timeout=5)
        assert r.status_code == 403
    r = requests.post(guest["url"] + "/run", json={"duration": 1}, headers={"X-Malloop-Token": "wrong"}, timeout=5)
    assert r.status_code == 403
    # A rejected multipart upload must still get a clean 403, not a connection reset.
    r = requests.post(guest["url"] + "/sample", files={"file": ("x.exe", b"MZ" * 5000)},
                      headers={"X-Malloop-Token": "wrong"}, timeout=5)
    assert r.status_code == 403
    assert guest["seen"] == {}                               # nothing ran


def test_upload_filename_cannot_escape_sample_dir(guest):
    files = {"file": ("../../evil.exe", b"MZ")}
    r = requests.post(guest["url"] + "/sample", files=files, headers={"X-Malloop-Token": TOKEN}, timeout=5)
    assert r.ok
    stored = guest_agent.state["sample"]
    assert stored.resolve().parent == (guest["work"] / "sample").resolve()
    assert not (guest["work"].parent / "evil.exe").exists()


def test_artifact_download_cannot_traverse(guest):
    (guest["work"]).mkdir(parents=True, exist_ok=True)
    (guest["work"] / "out").mkdir(exist_ok=True)
    (guest["work"] / "secret.txt").write_text("host secret")
    # Send raw paths so no client-side URL normalization hides the attempt.
    for path in ("/artifact/..", "/artifact/../secret.txt", "/artifact/..%2Fsecret.txt", "/artifact/%2e%2e/secret.txt"):
        conn = http.client.HTTPConnection("127.0.0.1", guest["port"], timeout=5)
        conn.request("GET", path, headers={"X-Malloop-Token": TOKEN})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        assert resp.status == 404, path
        assert b"host secret" not in body


# ---------------------------------------------------------------- dropped files and dumps

def created(path, image="C:\\malloop\\sample\\x.exe"):
    return {"id": 11, "TargetFilename": str(path), "Image": image}


@pytest.fixture
def drops(guest, tmp_path):
    guest_agent.OUT_DIR.mkdir(parents=True)
    d = tmp_path / "victim"
    d.mkdir()
    return d


def test_collects_files_the_sample_dropped(drops):
    payload, noise = drops / "stage2.dll", drops / "prefetch.dll"
    payload.write_bytes(b"MZ payload")
    noise.write_bytes(b"MZ noise")
    child = "C:\\Users\\a\\child.exe"
    events = [created(noise, "C:\\Windows\\svchost.exe"), created(payload, child), created(payload, child),
              {"id": 1, "Image": child, "ParentImage": "C:\\malloop\\sample\\X.exe", "CommandLine": "child"},
              created(drops / "deleted.exe"), created(guest_agent.OUT_DIR / "procmon.pml")]

    got, missed = guest_agent.collect_drops(events, "C:\\malloop\\sample\\x.exe")

    assert [(g["path"], g["from_sample"]) for g in got] == [(str(payload), True), (str(noise), False)]
    assert (guest_agent.OUT_DIR / got[0]["artifact"]).read_bytes() == b"MZ payload"
    assert missed == [{"path": str(drops / "deleted.exe"), "reason": "no longer on disk"}]


def test_run_sample_reports_dumps_and_drops(drops, monkeypatch):
    """The real run_sample with every process launch stubbed: nothing is executed."""
    payload = drops / "stage2.exe"
    snapshots = iter([{}, {70: {"ProcessId": 70, "ParentProcessId": 1}}])
    monkeypatch.setattr(guest_agent, "snapshot_processes", lambda: next(snapshots))
    monkeypatch.setattr(guest_agent, "ps", lambda *a, **kw: "")
    monkeypatch.setattr(guest_agent.shutil, "which", lambda name: None)
    monkeypatch.setattr(guest_agent.time, "sleep", lambda s: payload.write_bytes(b"MZ dropped"))
    monkeypatch.setattr(guest_agent.subprocess, "Popen", lambda *a, **kw: SimpleNamespace(pid=70))
    monkeypatch.setattr(guest_agent, "dump_process", lambda pid: (
        guest_agent.OUT_DIR / f"pid{pid}.dmp").write_bytes(b"MDMP" * 100))
    monkeypatch.setattr(guest_agent, "sysmon_events", lambda since: [created(payload)])
    guest_agent.state["sample"] = Path("C:\\malloop\\sample\\x.exe")

    report = REAL_RUN_SAMPLE(1, [], "none", dump=True)

    assert report["dropped_files"] == [{"artifact": "drop01.bin", "path": str(payload), "from_sample": True,
                                        "image": "C:\\malloop\\sample\\x.exe"}]
    assert report["artifacts"] == ["drop01.bin", "sysmon.json", "pid70.dmp"]  # smallest first


def test_drop_collection_is_bounded(drops, monkeypatch):
    monkeypatch.setattr(guest_agent, "DROP_MAX_FILES", 2)
    monkeypatch.setattr(guest_agent, "DROP_MAX_FILE_BYTES", 100)
    paths = [drops / n for n in ("note1.txt", "note2.txt", "big.exe", "run.exe")]
    for p in paths:
        p.write_bytes(b"x" * (101 if p.name == "big.exe" else 10))
    got, missed = guest_agent.collect_drops([created(p) for p in paths], "x.exe")
    # runnable types go first, so a flood of other files can't push the payload out
    assert [g["path"] for g in got] == [str(drops / "run.exe"), str(drops / "note1.txt")]
    assert {m["path"]: m["reason"].split(" ")[0] for m in missed} == {str(paths[2]): "larger", str(paths[1]): "file"}


def test_created_folders_are_not_reported_as_missing_files(drops):
    (drops / "newdir").mkdir()  # Sysmon logs folder creation as event 11 too
    assert guest_agent.collect_drops([created(drops / "newdir")], "x.exe") == ([], [])


def test_dump_survives_procdump_name_substitution(drops, monkeypatch):
    """ProcDump replaces PID (any case) and other keywords in the output file name, as this stand-in does."""
    requested = []

    def procdump(cmd, **kw):
        target = Path(cmd[-1])
        requested.append(target.name)
        name = re.sub("pid", cmd[-2], target.name, flags=re.I)
        target.with_name(name).write_bytes(b"MDMP")

    monkeypatch.setattr(guest_agent.shutil, "which", lambda name: name)
    monkeypatch.setattr(guest_agent.subprocess, "run", procdump)
    assert guest_agent.dump_process(1592) == {"artifacts": ["pid1592.dmp"]}
    assert not re.search("PROCESSNAME|PID|EXCEPTIONCODE|YYMMDD|HHMMSS", requested[0], re.I)
    assert [p.name for p in guest_agent.OUT_DIR.iterdir()] == ["pid1592.dmp"]


def test_drops_are_credited_when_the_sample_ran_from_a_renamed_copy(drops):
    """rundll32 can't take a path with spaces or commas, so such a DLL may be launched from a copy beside it."""
    payload, copy = drops / "stage2.exe", drops / "my_lib.dll"
    payload.write_bytes(b"MZ payload")
    copy.write_bytes(b"MZ copy")
    sample, rundll = str(drops / "my lib.dll"), "C:\\Windows\\System32\\rundll32.exe"
    start = {"id": 1, "Image": rundll, "ParentImage": sys.executable,
             "CommandLine": f'rundll32.exe "{PureWindowsPath(copy)},Run"'}
    got, _ = guest_agent.collect_drops([created(payload, rundll), created(copy, sys.executable), start], sample)
    assert [(g["path"], g["from_sample"]) for g in got] == [(str(payload), True)]  # and our own copy isn't a drop


def test_sample_processes_are_dumped_first():
    procs = {p: {"ProcessId": p, "ParentProcessId": pp} for p, pp in [(5, 1), (6, 1), (90, 80), (80, 70), (70, 4)]}
    assert guest_agent.dump_order(procs, before={6: {}}, root=70) == [70, 80, 90, 5]


def detonate_with(monkeypatch, tmp_path, files, artifacts=None):
    def run_sample(duration, args, network, dump=False):
        guest_agent.OUT_DIR.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (guest_agent.OUT_DIR / name).write_bytes(data)
        return {"artifacts": artifacts or list(files)}

    monkeypatch.setattr(guest_agent, "run_sample", run_sample)
    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    out = tmp_path / "out"
    out.mkdir()
    return RecordingVM().detonate(sample, 15, [], "none", out), out


def test_artifact_download_is_bounded(guest, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "ARTIFACT_MAX_FILE_BYTES", 1000)
    monkeypatch.setattr(config, "ARTIFACT_MAX_TOTAL_BYTES", 1500)
    report, out = detonate_with(monkeypatch, tmp_path, {"a": b"a" * 900, "b": b"b" * 1001, "c": b"c" * 900, "d": b"d"})
    assert sorted(p.name for p in out.iterdir()) == ["a", "d"]     # nothing partial is left behind
    assert [m["name"] for m in report["artifacts_not_collected"]] == ["b", "c"]


def test_hostile_artifact_list(guest, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "ARTIFACT_MAX_FILES", 2)  # two are requested: "7" and "ok"
    report, out = detonate_with(monkeypatch, tmp_path, {"ok": b"1", "late": b"1"},
                                artifacts=[7, "file:stream", "NUL", "ok", "late"])
    assert [p.name for p in out.iterdir()] == ["ok"]
    assert len(report["artifacts_not_collected"]) == 4


def test_artifact_redirects_are_not_followed(guest, tmp_path, monkeypatch):
    """A compromised guest must not be able to point the host at another server."""
    real = guest_agent.Handler.do_GET

    def do_GET(self):
        if self.path != "/artifact/a":
            return real(self)
        self.send_response(302)
        self.send_header("Location", "/artifact/secret")
        self.send_header("Content-Length", "0")
        self.end_headers()

    monkeypatch.setattr(guest_agent.Handler, "do_GET", do_GET)
    report, out = detonate_with(monkeypatch, tmp_path, {"a": b"1", "secret": b"2"}, artifacts=["a"])
    assert list(out.iterdir()) == [] and report["artifacts_not_collected"][0]["name"] == "a"


@pytest.mark.parametrize("drip_headers", [False, True])
def test_slow_transfer_cannot_outlast_the_time_limit(guest, tmp_path, monkeypatch, drip_headers):
    """A byte at a time never trips a socket timeout, so the limit has to hold on its own."""
    real = guest_agent.Handler.do_GET
    stop = threading.Event()

    def do_GET(self):
        if not self.path.startswith("/artifact/"):
            return real(self)
        if not drip_headers:
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
        try:
            while not stop.wait(0.05):
                self.wfile.write(b"x")
        except OSError:
            pass

    monkeypatch.setattr(guest_agent.Handler, "do_GET", do_GET)
    monkeypatch.setattr(config, "ARTIFACT_MAX_SECONDS", 1)
    timer = threading.Timer(8, stop.set)  # so a regression fails instead of hanging
    timer.start()
    began = time.monotonic()
    try:
        report, out = detonate_with(monkeypatch, tmp_path, {"a": b"1", "b": b"2"})
        assert time.monotonic() - began < 5
        assert [m["reason"] for m in report["artifacts_not_collected"]] == ["ran out of collection time"] * 2
        assert not (out / "a").exists()
    finally:
        timer.cancel()
        stop.set()
