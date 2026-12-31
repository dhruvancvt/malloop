"""Sandbox backend interface. A backend controls the VM lifecycle; the guest agent does the in-VM work."""
import contextlib
import re
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from urllib.parse import urlsplit

import requests

from .. import config
from ..fakedns import FakeDNS
from ..pcap import summarize as summarize_pcap

# Artifact names come from the guest: no separators, streams (`a:b`) or DOS device names.
ARTIFACT_NAME = re.compile(r"(?!(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$))[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}(?<!\.)", re.I)


def _guest_endpoint() -> tuple[str, int] | None:
    parts = urlsplit(config.GUEST_URL)
    return (parts.hostname, parts.port) if parts.hostname and parts.port else None


class Sandbox(ABC):
    @property
    def available(self) -> bool:
        """Whether this backend can actually detonate. When False, dynamic tools are hidden from the agent."""
        return True

    @abstractmethod
    def restore(self, capture: Path | None = None) -> None:
        """Revert the VM to the clean snapshot and power it on. If `capture` is given and the backend can,
        record the guest's network traffic to that pcap file until power-off."""

    @abstractmethod
    def poweroff(self) -> None:
        """Hard power-off. Always called after a detonation, even on errors."""

    # --- guest agent protocol (shared by all backends) ---

    def _guest(self, method: str, path: str, **kw):
        headers = {"X-Malloop-Token": config.GUEST_TOKEN}
        return requests.request(method, config.GUEST_URL + path, headers=headers, timeout=kw.pop("timeout", 30), **kw)

    def wait_for_guest(self, timeout: int = 180) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self._guest("GET", "/health", timeout=5).ok:
                    return
            except requests.RequestException:
                pass
            time.sleep(3)
        raise TimeoutError("guest agent did not come up")

    def _collect(self, names, out_dir: Path) -> list[dict]:
        """Copy artifacts out of the guest. The sample may control the guest by now, so the names, the number of
        files, their sizes and the time spent are all bounded here. Returns what was left behind."""
        missed = []
        total = count = 0
        deadline = time.monotonic() + config.ARTIFACT_MAX_SECONDS
        for listed in (names if isinstance(names, list) else [])[:1000]:
            name = Path(str(listed)).name
            if not ARTIFACT_NAME.fullmatch(name):
                reason = "unsafe name"
            elif count >= config.ARTIFACT_MAX_FILES:
                reason = f"file limit ({config.ARTIFACT_MAX_FILES}) reached"
            else:
                count += 1
                limit = min(config.ARTIFACT_MAX_FILE_BYTES, config.ARTIFACT_MAX_TOTAL_BYTES - total)
                size, reason = self._download(name, out_dir / name, limit, deadline)
                total += size
            if reason and len(missed) < 100:
                missed.append({"name": name[:100], "reason": reason})
        return missed

    def _download(self, name: str, dest: Path, limit: int, deadline: float) -> tuple[int, str | None]:
        """Returns the bytes kept and, if the file was not kept, why.

        The transfer runs in its own thread because a guest that trickles bytes never trips a socket timeout, not
        even while sending headers. A transfer that outlives the deadline is abandoned; it ends at the latest one
        read timeout after the VM is powered off, and only ever touches its own .part file."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 0, "ran out of collection time"
        part, cancelled, result = dest.with_name(dest.name + ".part"), threading.Event(), []
        worker = threading.Thread(target=lambda: result.append(self._transfer(name, part, limit, cancelled)), daemon=True)
        worker.start()
        worker.join(remaining)
        if worker.is_alive():
            cancelled.set()
            return 0, "ran out of collection time"
        size, reason = result[0] if result else (0, "transfer failed")
        if reason is None:
            try:
                part.replace(dest)
            except OSError as e:
                return 0, f"could not be saved: {type(e).__name__}"
        return size, reason

    def _transfer(self, name: str, dest: Path, limit: int, cancelled: threading.Event) -> tuple[int, str | None]:
        size, reason = 0, None
        try:
            # No redirects: they would let the guest send the host's request anywhere.
            with self._guest("GET", f"/artifact/{name}", timeout=60, stream=True, allow_redirects=False) as resp:
                if resp.status_code != 200:
                    return 0, f"guest answered HTTP {resp.status_code}"
                with dest.open("wb") as f:
                    for block in resp.iter_content(1 << 16):
                        size += len(block)
                        if size > limit:
                            reason = f"over the size limit ({limit} bytes left)"
                            break
                        if cancelled.is_set():
                            reason = "ran out of collection time"
                            break
                        f.write(block)
        except (requests.RequestException, OSError) as e:
            reason = f"transfer failed: {type(e).__name__}"
        if reason:
            dest.unlink(missing_ok=True)
            return 0, reason
        return size, None

    def detonate(self, sample: Path, duration: int, args: list[str], network: str, out_dir: Path,
                 dump: bool = False) -> dict:
        """Restore -> upload -> run -> collect -> power off. Returns the guest's telemetry report, plus a
        summary of the captured traffic and, for `simulated` runs, of what the fake DNS was asked."""
        # Kept beside out_dir, not in it: artifact names come from the guest, so a sample could otherwise
        # drop a file with the same name and have it overwrite the host's own capture.
        pcap_path = out_dir.with_suffix(".pcap")
        dns = FakeDNS(config.FAKEDNS_BIND, config.FAKEDNS_PORT) if network == "simulated" else None
        self.restore(capture=pcap_path)
        try:
            self.wait_for_guest()
            with sample.open("rb") as f:
                self._guest("POST", "/sample", files={"file": (sample.name, f)}).raise_for_status()
            with dns or contextlib.nullcontext():
                resp = self._guest("POST", "/run", json={"duration": duration, "args": args, "network": network,
                                                         "dump": dump}, timeout=duration + (480 if dump else 180))
            resp.raise_for_status()
            report = resp.json()
            if missed := self._collect(report.get("artifacts"), out_dir):
                report["artifacts_not_collected"] = missed
        finally:
            self.poweroff()
        if pcap_path.exists():
            report["pcap"] = summarize_pcap(pcap_path, _guest_endpoint(), config.PCAP_MAX_BYTES,
                                            config.PCAP_MAX_PACKETS)
        if dns is not None:
            report["fake_dns"] = dns.summary()
        return report


class NoSandbox(Sandbox):
    """Used when no VM is configured: dynamic actions return a clear refusal instead of running anything."""

    @property
    def available(self) -> bool:
        return False

    def restore(self, capture: Path | None = None) -> None:
        raise RuntimeError("no sandbox configured (set MALLOOP_SANDBOX)")

    def poweroff(self) -> None:
        pass

    def detonate(self, *a, **kw) -> dict:
        return {"skipped": "no sandbox backend configured; dynamic analysis unavailable"}


def get_sandbox() -> Sandbox:
    if config.SANDBOX_BACKEND == "virtualbox":
        from .virtualbox import VirtualBoxSandbox
        return VirtualBoxSandbox()
    if config.SANDBOX_BACKEND == "hyperv":
        from .hyperv import HyperVSandbox
        return HyperVSandbox()
    return NoSandbox()
