"""Host-side fake HTTP, TLS and SMTP services for `simulated` detonations.

The fake DNS sends every name to its own address in 192.0.2.0/24. When that address is assigned to the
host-only adapter (see the README), these listeners accept the connection that follows and record what the
sample sends: the actual C2 request, not just the destination port. Listeners open per address, just before
the DNS answer that announces it goes out, so each connection maps back to the name that led to it.

Everything received is attacker-controlled. Nothing is executed, relayed, resolved or written to disk; replies
are fixed strings; and connections, bytes, time and threads are all capped. Never binds a wildcard address.
"""
import base64
import binascii
import codecs
import contextlib
import datetime
import ipaddress
import re
import select
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

MAX_ADDRESSES = 64
MAX_NAMES_PER_ADDRESS = 10
MAX_CONNECTIONS = 300          # recorded per run; later ones are closed and counted
MAX_CONCURRENT = 32
MAX_CONN_BYTES = 8 * 1024**2   # read from one connection before it is closed
MAX_KEPT_BYTES = 4 * 1024**2   # request data kept across the whole run
MAX_LINE = 8192
MAX_HEADERS = 64
MAX_BODY_KEPT = 16384
MAX_RAW_KEPT = 4096
MAX_ITEMS = 20                 # HTTP requests or SMTP messages kept per connection
MAX_SMTP_COMMANDS = 500
MAX_RECIPIENTS = 50
IDLE_SECONDS = 10.0
RAW_IDLE_SECONDS = 3.0
SMTP_GREETING_DELAY = 1.0      # how long an SMTP client gets to start implicit TLS before it is greeted
CONNECTION_SECONDS = 60.0
CLOSING_SECONDS = 0.5          # what open connections get to finish once the run is over
WAIT_SLICE = 0.25

_REQUEST_LINE = re.compile(rb"([A-Za-z]{3,20}) (\S+) HTTP/1\.([01])\r?\n")
_HTTP_BODY = b"<html><body>OK</body></html>"


class _Closed(Exception):
    """The peer hung up, went idle, or used up its allowance."""


def _render(data: bytes) -> dict:
    """Text when it is text, hex otherwise, so nothing is lost and the report stays plain JSON."""
    try:
        # Not final: a multi-byte character cut off by a size limit doesn't turn the whole text into hex.
        text = codecs.getincrementaldecoder("utf-8")().decode(data)
        if all(c.isprintable() or c in "\r\n\t" for c in text):
            return {"text": text}
    except UnicodeDecodeError:
        pass
    return {"hex": data.hex()}


def _line_text(data: bytes) -> str:
    return data.decode("utf-8", "backslashreplace").strip()


def _b64(data: str) -> str:
    try:
        return base64.b64decode(data, validate=True).decode("utf-8", "backslashreplace")
    except (binascii.Error, ValueError):
        return data


def _tls_context() -> ssl.SSLContext:
    """Self-signed and regenerated each run, so no private key is ever kept or committed. Deliberately accepts
    obsolete protocol versions and ciphers: this is a lab listener and old malware uses them."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    # Wide validity window: the guest's clock comes from an old snapshot.
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=3650)).not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    with tempfile.TemporaryDirectory() as d:  # the ssl module only loads keys from files
        pem = Path(d) / "lab.pem"
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption())
                        + cert.public_bytes(serialization.Encoding.PEM))
        ctx.load_cert_chain(pem)

    def remember_sni(sock, server_name, _ctx):
        sock.malloop_sni = server_name

    ctx.sni_callback = remember_sni
    return ctx


class _Conn:
    """One accepted connection: a buffered reader with idle, total-time and total-byte limits."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""
        self.received = 0
        self.deadline = time.monotonic() + CONNECTION_SECONDS  # brought forward when the run ends
        self.tls_started_at: int | None = None  # `received` when TLS began

    def _arm(self, idle: float) -> None:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise _Closed
        self.sock.settimeout(min(idle, left))

    def _wait(self, op: Callable, idle: float):
        """Run a resumable socket operation in short slices. On Windows nothing done to the socket from another
        thread wakes a blocked recv, so this is what lets a connection notice that the run has ended."""
        give_up = time.monotonic() + idle
        while True:
            self._arm(WAIT_SLICE)
            try:
                return op()
            except TimeoutError:
                if time.monotonic() >= give_up:
                    raise

    def peek(self, idle: float) -> bytes:
        """The first byte without consuming it (a TLS handshake has to see it again), or b"" on silence."""
        try:
            data = self._wait(lambda: self.sock.recv(1, socket.MSG_PEEK), idle)
        except TimeoutError:
            return b""
        if not data:
            raise _Closed
        return data

    def fill(self, idle: float | None = None) -> None:
        if self.received >= MAX_CONN_BYTES:
            raise _Closed
        try:
            data = self._wait(lambda: self.sock.recv(8192), IDLE_SECONDS if idle is None else idle)  # small, so consuming the buffer line by line stays cheap
        except TimeoutError:
            raise _Closed from None
        if not data:
            raise _Closed
        self.received += len(data)
        self.buf += data

    def line(self) -> bytes:
        while b"\n" not in self.buf[:MAX_LINE]:
            if len(self.buf) >= MAX_LINE:
                raise _Closed
            self.fill()
        line, _, self.buf = self.buf.partition(b"\n")
        return line.rstrip(b"\r")

    def send(self, data: bytes) -> None:
        self._arm(IDLE_SECONDS)
        self.sock.sendall(data)

    def start_tls(self, ctx: ssl.SSLContext) -> None:
        self._arm(IDLE_SECONDS)
        self.tls_started_at = self.received
        self.buf = b""  # plaintext sent ahead of the handshake must not be read as if it came through TLS
        self.sock = ctx.wrap_socket(self.sock, server_side=True, do_handshake_on_connect=False)
        self._wait(self.sock.do_handshake, IDLE_SECONDS)


class FakeServices:
    """Accepts connections on sinkhole addresses for the duration of a `with` block.

    Call `open_for(name, ip)` before a DNS answer pointing at `ip` is sent. Degrades instead of raising: an
    address that isn't assigned to this host, or a port already in use, ends up in `summary()`.
    """

    def __init__(self, ports: list[int], smtp_ports: list[int]):
        self.ports = {**dict.fromkeys(ports, False), **dict.fromkeys(smtp_ports, True)}  # port -> speaks SMTP
        self.records: list[dict] = []
        self.dropped = 0
        self.names: dict[str, list[str]] = {}
        self.listening: list[tuple[str, int]] = []
        self.errors: dict[str, str] = {}
        self.tls_error: str | None = None
        self._ctx: ssl.SSLContext | None = None
        self._kept = 0
        self._active: set[_Conn] = set()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()

    def __enter__(self) -> "FakeServices":
        if self.ports:
            try:
                self._ctx = _tls_context()
            except ImportError:
                self.tls_error = "the cryptography package is not installed, so TLS connections can't be decrypted"
            except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
                self.tls_error = f"could not set up TLS: {e}"
        return self

    def __exit__(self, *exc) -> bool:
        self._stop.set()
        with self._lock:
            active, threads = list(self._active), list(self._threads)
        for conn in active:
            conn.deadline = min(conn.deadline, time.monotonic() + CLOSING_SECONDS)
        deadline = time.monotonic() + 5
        for t in threads:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        return False

    def open_for(self, name: str, ip: str) -> None:
        """Start listening on `ip` on behalf of `name`. Only ever called from the fake DNS thread."""
        if ip in self.names:
            if name not in self.names[ip] and len(self.names[ip]) < MAX_NAMES_PER_ADDRESS:
                self.names[ip].append(name)
            return
        if self._stop.is_set() or len(self.names) >= MAX_ADDRESSES or ipaddress.IPv4Address(ip).is_unspecified:
            return
        self.names[ip] = [name]
        socks = {}
        for port, smtp in self.ports.items():
            try:
                sock = socket.create_server((ip, port))
            except OSError as e:
                self.errors[f"{ip}:{port}"] = str(e)
                continue
            sock.setblocking(False)
            socks[sock] = smtp
            self.listening.append(sock.getsockname())
        if socks:
            self._spawn(self._accept, socks)

    def _spawn(self, target, *args) -> None:
        t = threading.Thread(target=target, args=args, name="malloop-fakeservices", daemon=True)
        with self._lock:
            self._threads = [x for x in self._threads if x.is_alive()] + [t]
            t.start()

    def _accept(self, socks: dict[socket.socket, bool]) -> None:
        try:
            while not self._stop.is_set():
                for listener in select.select(list(socks), [], [], 0.25)[0]:
                    try:
                        sock, peer = listener.accept()
                    except OSError:  # the client was gone before we got to it
                        continue
                    self._admit(sock, peer, listener.getsockname(), socks[listener])
        finally:
            for s in socks:
                s.close()

    def _admit(self, sock: socket.socket, peer, local, smtp: bool) -> None:
        with self._lock:
            if self._stop.is_set() or len(self.records) >= MAX_CONNECTIONS or len(self._active) >= MAX_CONCURRENT:
                self.dropped += 1
                sock.close()
                return
            record = {"dst": f"{local[0]}:{local[1]}", "via_dns": ", ".join(self.names[local[0]]),
                      "src_port": peer[1], "protocol": "none"}
            conn = _Conn(sock)
            self.records.append(record)
            self._active.add(conn)
        self._spawn(self._handle, conn, record, smtp)

    def _handle(self, conn: _Conn, record: dict, smtp: bool) -> None:
        try:
            first = conn.peek(SMTP_GREETING_DELAY if smtp else IDLE_SECONDS)
            if first == b"\x16" and self._ctx:
                self._start_tls(conn, record)
            elif first == b"\x16":
                record["tls"] = {"error": self.tls_error}
            if smtp:
                self._smtp(conn, record)
            else:
                self._http_or_raw(conn, record)
        except _Closed:
            pass
        except ssl.SSLError as e:
            # Also raised after the handshake: a TLS 1.3 client only rejects the certificate once we think we're done.
            record.setdefault("tls", {})["error"] = e.reason or str(e)
        except (OSError, ValueError) as e:
            record["error"] = f"{type(e).__name__}: {e}"
        finally:
            record["bytes_received"] = conn.received
            if conn.tls_started_at == conn.received:
                # A client that rejects the certificate may just reset the connection, losing its TLS alert.
                record["tls"].setdefault("error", "the client sent nothing after the TLS handshake")
            with self._lock:
                self._active.discard(conn)
            with contextlib.suppress(OSError):
                conn.sock.close()

    def _start_tls(self, conn: _Conn, record: dict) -> None:
        record["protocol"] = "tls"
        tls = record["tls"] = {}
        try:
            conn.start_tls(self._ctx)
        finally:
            if sni := getattr(conn.sock, "malloop_sni", None):
                tls["sni"] = sni
            if isinstance(conn.sock, ssl.SSLSocket) and conn.sock.version():
                tls["version"] = conn.sock.version()

    def _keep(self, data: bytes, limit: int) -> bytes:
        """As much of `data` as the per-item limit and what is left of the run's allowance permit."""
        with self._lock:
            data = data[:max(0, min(limit, MAX_KEPT_BYTES - self._kept))]
            self._kept += len(data)
        return data

    # --- HTTP, and anything else that speaks first ---

    def _http_or_raw(self, conn: _Conn, record: dict) -> None:
        """Decided by content, not port: C2s run HTTP on 443 and their own protocols on 80."""
        while True:
            try:
                while b"\n" not in conn.buf and len(conn.buf) < MAX_LINE and (
                        not conn.buf or conn.buf[:1].isalpha()):
                    conn.fill(RAW_IDLE_SECONDS if conn.buf else IDLE_SECONDS)
            except _Closed:
                if not conn.buf:
                    raise
            requests = record.setdefault("requests", []) if record["protocol"] == "http" else []
            m = _REQUEST_LINE.match(conn.buf)
            if not m:
                self._raw(conn, record)
                return
            record["protocol"] = "http"
            record.setdefault("requests", requests)
            if len(requests) >= MAX_ITEMS:
                record["more_requests"] = True
                return
            conn.buf = conn.buf[m.end():]
            if not self._http_request(conn, record, requests, *m.groups()):
                return

    def _http_request(self, conn: _Conn, record: dict, requests: list, method: bytes, target: bytes,
                      minor: bytes) -> bool:
        """Record one request and answer it. Returns whether the connection stays open for another."""
        req = {"method": _line_text(method), "target": _line_text(self._keep(target, MAX_LINE)), "headers": []}
        requests.append(req)  # recorded first, so a request cut off halfway still shows up
        headers: dict[str, str] = {}
        for _ in range(MAX_HEADERS):
            line = conn.line()
            if not line:
                break
            name, _, value = _line_text(self._keep(line, MAX_LINE)).partition(":")
            req["headers"].append([name, value.strip()])
            headers.setdefault(name.lower(), value.strip())
        else:
            req["error"] = "too many headers"
            return False
        scheme = "https" if "tls" in record else "http"
        host = headers.get("host") or record["via_dns"].split(", ")[0]
        req["url"] = req["target"] if "://" in req["target"] else f"{scheme}://{host}{req['target']}"

        length = headers.get("content-length", "0")
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        if chunked or length != "0":
            if headers.get("expect", "").lower() == "100-continue":
                conn.send(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = bytearray()
            req["body_bytes"] = 0
            try:
                if chunked:
                    while size := int(conn.line().split(b";")[0], 16):
                        self._body(conn, req, body, size)
                        conn.line()
                    while conn.line():  # trailers
                        pass
                else:
                    self._body(conn, req, body, int(length))
            finally:
                req["body"] = _render(self._keep(bytes(body), MAX_BODY_KEPT))
        keep_alive = minor == b"1" and headers.get("connection", "").lower() != "close"
        conn.send(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: %d\r\n"
                  b"Connection: %s\r\n\r\n" % (len(_HTTP_BODY), b"keep-alive" if keep_alive else b"close")
                  + (b"" if method.upper() == b"HEAD" else _HTTP_BODY))
        return keep_alive

    @staticmethod
    def _body(conn: _Conn, req: dict, body: bytearray, size: int) -> None:
        """Consume `size` bytes, keeping the head. The declared size is only a loop bound: bytes are counted as
        they arrive and the connection's own limits still apply."""
        if size < 0:
            raise ValueError("negative length")
        while size:
            if not conn.buf:
                conn.fill()
            chunk, conn.buf = conn.buf[:size], conn.buf[size:]
            size -= len(chunk)
            req["body_bytes"] += len(chunk)
            body += chunk[:max(0, MAX_BODY_KEPT - len(body))]

    def _raw(self, conn: _Conn, record: dict) -> None:
        """Not HTTP: keep the opening bytes, which is where custom protocols put their check-in."""
        if record["protocol"] in ("none", "tls"):
            record["protocol"] = "raw"
        try:
            while len(conn.buf) < MAX_RAW_KEPT:
                conn.fill(RAW_IDLE_SECONDS)
        finally:
            record["data"] = _render(self._keep(conn.buf, MAX_RAW_KEPT))

    # --- SMTP ---

    def _smtp(self, conn: _Conn, record: dict) -> None:
        record["protocol"] = "smtp"
        smtp = record["smtp"] = {"messages": []}
        message: dict = {}
        conn.send(b"220 mail ESMTP ready\r\n")
        for _ in range(MAX_SMTP_COMMANDS):
            line = _line_text(conn.line())
            verb, _, rest = line.partition(" ")
            verb, rest = verb.upper(), rest.strip()
            if verb in ("EHLO", "HELO"):
                smtp["helo"] = self._text(rest)
                extensions = ["mail"]
                if verb == "EHLO":
                    if self._ctx and "tls" not in record:
                        extensions.append("STARTTLS")
                    extensions += ["AUTH LOGIN PLAIN", "8BITMIME"]
                for i, ext in enumerate(extensions):
                    conn.send(f"250{' ' if i == len(extensions) - 1 else '-'}{ext}\r\n".encode())
            elif verb == "STARTTLS" and self._ctx and "tls" not in record:
                conn.send(b"220 ready for TLS\r\n")
                self._start_tls(conn, record)
                record["protocol"] = "smtp"
            elif verb == "AUTH":
                self._smtp_auth(conn, smtp, rest)
            elif verb == "MAIL":
                message = {"from": self._text(rest), "to": []}
                conn.send(b"250 OK\r\n")
            elif verb == "RCPT":
                to = message.setdefault("to", [])
                if len(to) < MAX_RECIPIENTS:
                    to.append(self._text(rest))
                conn.send(b"250 OK\r\n")
            elif verb == "DATA":
                if len(smtp["messages"]) >= MAX_ITEMS:
                    smtp["more_messages"] = True
                    return
                smtp["messages"].append(message)
                conn.send(b"354 go ahead\r\n")
                self._smtp_data(conn, message)
                message = {}
                conn.send(b"250 OK queued\r\n")
            elif verb == "QUIT":
                conn.send(b"221 bye\r\n")
                return
            elif verb in ("RSET", "NOOP"):
                message = {} if verb == "RSET" else message
                conn.send(b"250 OK\r\n")
            else:
                conn.send(b"502 not implemented\r\n")

    def _text(self, text: str) -> str:
        return self._keep(text.encode(), 1024).decode("utf-8", "ignore")

    def _smtp_auth(self, conn: _Conn, smtp: dict, rest: str) -> None:
        """Always succeeds. The credentials are the point: they identify the exfiltration mailbox."""
        def ask(prompt: bytes) -> str:
            conn.send(b"334 " + base64.b64encode(prompt) + b"\r\n")
            return _line_text(conn.line())

        mechanism, _, initial = rest.partition(" ")
        auth = smtp["auth"] = {"mechanism": self._text(mechanism.upper())}
        if auth["mechanism"] == "LOGIN":
            auth["username"] = self._text(_b64(initial or ask(b"Username:")))
            auth["password"] = self._text(_b64(ask(b"Password:")))
        elif auth["mechanism"] == "PLAIN":
            parts = _b64(initial or ask(b"")).split("\0")
            if len(parts) == 3:
                auth["username"], auth["password"] = self._text(parts[1]), self._text(parts[2])
        else:
            conn.send(b"504 unsupported mechanism\r\n")
            return
        conn.send(b"235 authenticated\r\n")

    def _smtp_data(self, conn: _Conn, message: dict) -> None:
        body = bytearray()
        message["data_bytes"] = 0
        try:
            while (line := conn.line()) != b".":
                line = line[1:] if line.startswith(b".") else line
                message["data_bytes"] += len(line) + 2
                body += (line + b"\r\n")[:max(0, MAX_BODY_KEPT - len(body))]
        finally:
            message["data"] = _render(self._keep(bytes(body), MAX_BODY_KEPT))

    def summary(self) -> dict:
        """Everything recorded, for the run's evidence file. `summarize` makes the version the agent sees."""
        if not self.ports:
            return {"skipped": "no fake service ports configured"}
        if self.errors and not self.listening:
            where, why = next(iter(self.errors.items()))
            return {"skipped": f"could not listen on {where}: {why}. The sinkhole addresses must be assigned to the "
                               "host-only adapter once; see 'Fake services' in the README."}
        out = {"listening": sorted({f"{ip}:{port}" for ip, port in self.listening}),
               "connections": self.records, "dropped": self.dropped}
        if self.errors:
            out["errors"] = dict(list(self.errors.items())[:20])
        if self.tls_error:
            out["tls_error"] = self.tls_error
        return out


def summarize(services: dict, limit: int) -> dict:
    """Compact a `FakeServices.summary()` to about `limit` characters: repeats (beacons) are counted, long values
    are cut, and once the space is used up the remaining distinct entries are only counted."""
    if "connections" not in services:
        return services

    def cut(value, n: int) -> str:
        text = str(value)
        return text if len(text) <= n else text[:n] + f" ...[+{len(text) - n} chars]"

    def preview(data: dict | None) -> str | None:
        if not data:
            return None
        return cut(data["text"], 300) if "text" in data else "hex:" + cut(data["hex"], 200)

    entries: dict[str, dict] = {}

    def add(entry: dict) -> None:
        entry = {k: v for k, v in entry.items() if v not in (None, "", [], {})}
        seen = entries.setdefault(repr(entry), entry)
        seen["count"] = seen.get("count", 0) + 1

    for c in services["connections"]:
        base = {"protocol": c["protocol"], "dst": c["dst"], "via_dns": cut(c["via_dns"], 200),
                "tls": {k: cut(v, 200) for k, v in (c.get("tls") or {}).items()}}
        for r in c.get("requests") or []:
            add({**base, "method": r["method"], "url": cut(r.get("url", r["target"]), 300),
                 "headers": {cut(k, 60): cut(v, 150) for k, v in r["headers"][:12]},
                 "body_bytes": r.get("body_bytes"), "body": preview(r.get("body"))})
        smtp = c.get("smtp") or {}
        if smtp:
            login = {**base, "helo": cut(smtp.get("helo", ""), 100),
                     "auth": {k: cut(v, 150) for k, v in (smtp.get("auth") or {}).items()}}
            for m in smtp["messages"] or [{}]:
                add({**login, "from": cut(m.get("from", ""), 150), "to": [cut(t, 150) for t in m.get("to", [])[:5]],
                     "data_bytes": m.get("data_bytes"), "data": preview(m.get("data"))})
        if not smtp and not c.get("requests"):
            add({**base, "data": preview(c.get("data")), "error": c.get("error")})

    out = {k: v for k, v in services.items() if k not in ("connections", "listening", "errors")}
    out["connection_count"] = len(services["connections"])
    if services.get("errors"):
        out["ports_unavailable"] = len(services["errors"])
    out["captured"], used = [], 0
    for entry in entries.values():
        used += len(repr(entry))
        if used > limit and out["captured"]:
            break
        out["captured"].append(entry)
    if omitted := len(entries) - len(out["captured"]):
        out["omitted"] = omitted
    return out
