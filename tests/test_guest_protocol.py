"""Host <-> guest protocol tests.

Runs the real guest agent HTTP server on localhost and drives it with the real Sandbox.detonate().
Only the VM lifecycle (restore/poweroff) and the actual sample execution (run_sample) are stubbed,
so nothing is ever executed.
"""
import http.client
import threading
from http.server import ThreadingHTTPServer

import pytest
import requests
from test_pcap import build_pcap, dns_frame

from malloop import config
from malloop.guest import guest_agent
from malloop.sandbox.base import Sandbox

TOKEN = "test-token-123"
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

    def fake_run_sample(duration, args, network, dump=False, export=None):
        sample = guest_agent.state["sample"]
        seen.update(sample=sample, data=sample.read_bytes(), duration=duration, args=args, network=network, dump=dump,
                    export=export)
        guest_agent.OUT_DIR.mkdir(parents=True, exist_ok=True)
        (guest_agent.OUT_DIR / "sysmon.json").write_text('[{"id": 22, "QueryName": "evil.example.xyz"}]')
        (guest_agent.OUT_DIR / "screen.png").write_bytes(b"\x89PNG fake")
        return {"launch": {"pid": 1, "export": export}, "sysmon_events": [{"id": 22, "QueryName": "evil.example.xyz"}],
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
    def run_sample(duration, args, network, dump=False, export=None):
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
    for path in ("/artifact/../secret.txt", "/artifact/..%2Fsecret.txt", "/artifact/%2e%2e/secret.txt"):
        conn = http.client.HTTPConnection("127.0.0.1", guest["port"], timeout=5)
        conn.request("GET", path, headers={"X-Malloop-Token": TOKEN})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        assert resp.status == 404, path
        assert b"host secret" not in body


def test_export_reaches_the_guest(guest, tmp_path):
    sample = tmp_path / "x.dll"
    sample.write_bytes(b"MZ")
    (tmp_path / "out").mkdir()
    report = RecordingVM().detonate(sample, 15, [], "none", tmp_path / "out", export="StartW")
    assert guest["seen"]["export"] == "StartW" and "export_note" not in report


def test_guest_that_ignores_the_export_is_flagged(guest, tmp_path, monkeypatch):
    """The guest agent is baked into the VM snapshot, so an old one can be paired with a newer host."""
    monkeypatch.setattr(guest_agent, "run_sample", lambda *a, **kw: {"launch": {"pid": 1}, "artifacts": []})
    sample = tmp_path / "x.dll"
    sample.write_bytes(b"MZ")
    (tmp_path / "out").mkdir()
    report = RecordingVM().detonate(sample, 15, [], "none", tmp_path / "out", export="StartW")
    assert "StartW was not called" in report["export_note"]
    assert "export_note" not in RecordingVM().detonate(sample, 15, [], "none", tmp_path / "out")
    # An old guest does load a .dll by default, but launches any other name like an EXE
    assert "export_note" not in RecordingVM().detonate(sample, 15, [], "none", tmp_path / "out", export="DllMain")
    unnamed = sample.rename(tmp_path / "0123abcd")
    report = RecordingVM().detonate(unnamed, 15, [], "none", tmp_path / "out", export="DllMain")
    assert "DllMain was not called" in report["export_note"]


def test_launch_command(tmp_path):
    dll = tmp_path / "x.dll"
    assert guest_agent.launch_command(dll, ["a b", "c"], "StartW") == ["rundll32.exe", f"{dll},StartW", "a b", "c"]
    assert guest_agent.launch_command(dll, [], "#2") == ["rundll32.exe", f"{dll},#2"]
    assert guest_agent.launch_command(dll, [], None) == ["rundll32.exe", f"{dll},DllMain"]
    ocx = tmp_path / "x.ocx"
    assert guest_agent.launch_command(ocx, [], "StartW") == ["rundll32.exe", f"{ocx},StartW"]
    exe = tmp_path / "x y.exe"
    assert guest_agent.launch_command(exe, ["-i"], None) == [str(exe), "-i"]


@pytest.mark.parametrize("name,safe", [("0123abcd", "0123abcd.dll"), ("my sample,1.dll", "my_sample_1.dll")])
def test_dll_with_a_name_rundll32_cannot_load_is_copied(tmp_path, name, safe):
    """LoadLibrary appends .dll to a name without an extension, and rundll32 splits `path,Export` at spaces and commas."""
    sample = tmp_path / name
    sample.write_bytes(b"MZ")
    assert guest_agent.launch_command(sample, [], "StartW") == ["rundll32.exe", f"{tmp_path / safe},StartW"]
    assert (tmp_path / safe).read_bytes() == b"MZ"


@pytest.mark.parametrize("export", ["a b", "x,y", 'x"', "#", "#x", "a&b"])
def test_guest_refuses_malformed_exports(tmp_path, export):
    with pytest.raises(ValueError):
        guest_agent.launch_command(tmp_path / "x.dll", [], export)
