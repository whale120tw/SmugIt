"""Low-level primitives for smugit.

Everything here speaks bytes. We never use http.client / requests / urllib for
sending, because those libraries normalise headers and refuse malformed framing
(duplicate Content-Length, obfuscated Transfer-Encoding, bare LF, ...) which is
exactly the raw material of request smuggling. We hand-assemble request bytes
and talk to a raw socket (optionally TLS-wrapped).
"""
from __future__ import annotations

import itertools
import re
import select
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_match_cache: dict[str, "re.Pattern[bytes]"] = {}

# --------------------------------------------------------------------------- #
# Optional wire recorder (see record.py). Off by default: every send/recv hook
# below short-circuits on a single `is None` check, so a normal run pays nothing.
# Purely additive — the recorder never influences detection.
# --------------------------------------------------------------------------- #
_RECORDER = None
_cid_counter = itertools.count(1)


def set_recorder(rec) -> None:
    """Install (or clear, with None) the process-wide wire recorder."""
    global _RECORDER
    _RECORDER = rec


def rec_mark(text: str) -> None:
    """Annotate the wire log (probe / verdict / section boundary). No-op when no
    recorder is installed; never raises into the caller."""
    rec = _RECORDER
    if rec is not None:
        try:
            rec.mark(text)
        except Exception:  # noqa: BLE001
            pass


def find_match(raw: bytes, pattern: str | None) -> str | None:
    """First substring of `raw` matching the user regex `pattern` (bytes, case-
    insensitive), or None. Nothing is hardcoded: a falsy pattern returns None and
    callers fall back to structural signals. Shared by the oracle and smug so the
    success criterion is identical everywhere."""
    if not pattern:
        return None
    rx = _match_cache.get(pattern)
    if rx is None:
        try:
            rx = re.compile(pattern.encode(), re.I)
        except re.error:
            rx = re.compile(re.escape(pattern.encode()), re.I)
        _match_cache[pattern] = rx
    m = rx.search(raw or b"")
    if not m:
        return None
    try:
        return m.group(0).decode("latin1")
    except Exception:  # noqa: BLE001
        return repr(m.group(0))

CRLF = b"\r\n"


# --------------------------------------------------------------------------- #
# Target
# --------------------------------------------------------------------------- #
@dataclass
class Target:
    """A parsed target endpoint."""
    host: str
    port: int
    tls: bool
    path: str = "/"
    host_header: str = ""  # value for the Host header (host[:port])

    @classmethod
    def parse(cls, raw: str, default_tls: bool | None = None) -> "Target":
        """Accept 'https://h:443/p', 'h:8080', or bare 'h'."""
        s = raw.strip()
        if "://" not in s:
            # guess scheme: if default_tls given use it, else assume http
            scheme = "https" if default_tls else "http"
            s = f"{scheme}://{s}"
        u = urlsplit(s)
        tls = u.scheme == "https"
        host = u.hostname or ""
        port = u.port or (443 if tls else 80)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        # Host header: include port only when non-default
        if (tls and port == 443) or (not tls and port == 80):
            host_header = host
        else:
            host_header = f"{host}:{port}"
        return cls(host=host, port=port, tls=tls, path=path, host_header=host_header)

    def __str__(self) -> str:
        scheme = "https" if self.tls else "http"
        return f"{scheme}://{self.host}:{self.port}{self.path}"


# --------------------------------------------------------------------------- #
# Request specification + raw builder
# --------------------------------------------------------------------------- #
@dataclass
class RequestSpec:
    """Logical description of one HTTP/1.x request.

    `headers` is an ordered list of (name, value) *str* pairs; they are emitted
    verbatim (we do not add Content-Length / Transfer-Encoding automatically).
    `raw_header_lines` lets a technique inject fully pre-formatted header-line
    bytes (including deliberately malformed ones) that bypass str formatting.
    """
    method: str = "GET"
    path: str = "/"
    host_header: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    raw_header_lines: list[bytes] = field(default_factory=list)
    body: bytes = b""
    version: str = "HTTP/1.1"
    add_host: bool = True

    def build(self) -> bytes:
        out = bytearray()
        out += f"{self.method} {self.path} {self.version}".encode() + CRLF
        have_host = any(n.lower() == "host" for n, _ in self.headers)
        if self.add_host and not have_host and self.host_header:
            out += f"Host: {self.host_header}".encode() + CRLF
        for name, value in self.headers:
            out += f"{name}: {value}".encode() + CRLF
        for raw in self.raw_header_lines:
            out += raw + CRLF
        out += CRLF
        out += self.body
        return bytes(out)


# --------------------------------------------------------------------------- #
# Response
# --------------------------------------------------------------------------- #
@dataclass
class Response:
    status: int | None
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    raw: bytes
    elapsed: float
    timed_out: bool
    closed: bool  # peer closed the connection

    def header(self, name: str) -> str | None:
        nl = name.lower()
        for n, v in self.headers:
            if n.lower() == nl:
                return v
        return None

    @property
    def status_line(self) -> str:
        return f"{self.status} {self.reason}".strip()


class TransportError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Connection (raw socket, keep-alive / sticky capable)
# --------------------------------------------------------------------------- #
class Connection:
    """A single TCP/TLS connection.

    Supports sending several requests on the same socket (keep-alive / sticky /
    pipelining) — required for differential confirmation and for CVEs/techniques
    that only desync across consecutive requests on one connection.
    """

    def __init__(
        self,
        target: Target,
        timeout: float = 5.0,
        verify: bool = False,
        alpn: list[str] | None = None,
    ):
        self.target = target
        self.timeout = timeout
        self.verify = verify
        self.alpn = alpn or ["http/1.1"]
        self.sock: socket.socket | None = None
        self.negotiated_alpn: str | None = None
        self.cid = next(_cid_counter)  # wire-recorder connection id (cosmetic when off)
        # Bytes already received that belong to the NEXT response on this socket.
        # read_response reads EXACTLY one framed response and stashes the remainder
        # here, so a pipelined/queued response is not swallowed into the previous
        # one's body (which otherwise caused trailing-response false positives).
        self._buf: bytes = b""

    # -- lifecycle -------------------------------------------------------- #
    def connect(self) -> "Connection":
        raw = socket.create_connection(
            (self.target.host, self.target.port), timeout=self.timeout
        )
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.target.tls:
            ctx = ssl.create_default_context()
            if not self.verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_alpn_protocols(self.alpn)
            except NotImplementedError:
                pass
            self.sock = ctx.wrap_socket(raw, server_hostname=self.target.host)
            try:
                self.negotiated_alpn = self.sock.selected_alpn_protocol()
            except Exception:
                self.negotiated_alpn = None
        else:
            self.sock = raw
        self.sock.settimeout(self.timeout)
        return self

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def __enter__(self) -> "Connection":
        return self.connect()

    def __exit__(self, *exc) -> None:
        self.close()

    # -- raw io ----------------------------------------------------------- #
    def send(self, data: bytes) -> None:
        if self.sock is None:
            raise TransportError("socket not connected")
        self.sock.sendall(data)
        rec = _RECORDER
        if rec is not None:
            try:
                rec.on_send(self.cid, data)
            except Exception:  # noqa: BLE001
                pass

    def _rec_recv(self, resp: "Response") -> "Response":
        """Record a received response (if recording) and return it unchanged."""
        rec = _RECORDER
        if rec is not None:
            try:
                rec.on_recv(self.cid, resp)
            except Exception:  # noqa: BLE001
                pass
        return resp

    def _recv_until(self, terminator: bytes, deadline: float,
                    prebuf: bytes = b"") -> tuple[bytes, bool, bool]:
        """Read until `terminator` appears. Returns (data, timed_out, closed)."""
        buf = bytearray(prebuf)
        while terminator not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(buf), True, False
            r, _, _ = select.select([self.sock], [], [], remaining)
            if not r:
                return bytes(buf), True, False
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                return bytes(buf), True, False
            except OSError:
                return bytes(buf), False, True
            if not chunk:
                return bytes(buf), False, True
            buf += chunk
        return bytes(buf), False, False

    def _recv_n(self, n: int, prebuf: bytes, deadline: float) -> tuple[bytes, bool, bool]:
        buf = bytearray(prebuf)
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(buf), True, False
            r, _, _ = select.select([self.sock], [], [], remaining)
            if not r:
                return bytes(buf), True, False
            try:
                chunk = self.sock.recv(min(65536, n - len(buf)))
            except (socket.timeout, ssl.SSLWantReadError):
                return bytes(buf), True, False
            except OSError:
                return bytes(buf), False, True
            if not chunk:
                return bytes(buf), False, True
            buf += chunk
        return bytes(buf), False, False

    def read_response(self, timeout: float | None = None) -> Response:
        """Read exactly one HTTP/1.x response, measuring wall-clock time.

        For smuggling detection the important signals are `timed_out` (the peer
        stalled, e.g. a parser waiting for bytes that never come) and `elapsed`.
        Body parsing is best-effort; a stall mid-body still yields a Response
        with timed_out=True.
        """
        if self.sock is None:
            raise TransportError("socket not connected")
        t0 = time.monotonic()
        deadline = t0 + (timeout if timeout is not None else self.timeout)

        # Seed from any bytes already buffered from a prior over-read (the next
        # pipelined/queued response), then clear the stash.
        prebuf, self._buf = self._buf, b""
        head, timed_out, closed = self._recv_until(b"\r\n\r\n", deadline, prebuf)
        if b"\r\n\r\n" not in head:
            return self._rec_recv(Response(
                status=None, reason="", headers=[], body=b"", raw=head,
                elapsed=time.monotonic() - t0, timed_out=timed_out, closed=closed,
            ))

        header_blob, _, rest = head.partition(b"\r\n\r\n")
        lines = header_blob.split(b"\r\n")
        status_line = lines[0].decode("latin-1", "replace")
        status: int | None = None
        reason = ""
        parts = status_line.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""

        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if b":" in line:
                n, _, v = line.partition(b":")
                headers.append(
                    (n.decode("latin-1", "replace").strip(),
                     v.decode("latin-1", "replace").strip())
                )

        def hv(name: str) -> str | None:
            nl = name.lower()
            for n, v in headers:
                if n.lower() == nl:
                    return v
            return None

        body = b""
        leftover = b""
        te = (hv("transfer-encoding") or "").lower()
        cl = hv("content-length")
        if status is not None and (status < 200 or status in (204, 304)):
            body = b""
            leftover = rest  # 1xx/204/304 have no body; rest is the next response
        elif "chunked" in te:
            body, leftover, timed_out, closed = self._read_chunked(rest, deadline)
        elif cl is not None and cl.strip().isdigit():
            n = int(cl)
            if len(rest) >= n:
                # the body (and possibly the NEXT response) already arrived in one
                # read: take EXACTLY n bytes, stash the remainder for the next read.
                body, leftover = rest[:n], rest[n:]
            else:
                full, timed_out, closed = self._recv_n(n, rest, deadline)
                body, leftover = full[:n], full[n:]
        elif (hv("connection") or "").lower() == "close":
            body, timed_out, closed = self._recv_until_close(rest, deadline)
        else:
            # No framing info: grab whatever is buffered without blocking long.
            body = rest

        self._buf = leftover
        raw = header_blob + b"\r\n\r\n" + body
        return self._rec_recv(Response(
            status=status, reason=reason, headers=headers, body=body, raw=raw,
            elapsed=time.monotonic() - t0, timed_out=timed_out, closed=closed,
        ))

    def _read_chunked(self, prebuf: bytes, deadline: float):
        """Return (body, leftover, timed_out, closed). `leftover` is any bytes after
        the terminating 0-chunk (+ trailers) - the start of the NEXT response."""
        buf = bytearray(prebuf)
        out = bytearray()
        while True:
            # ensure we have a full size line
            while b"\r\n" not in buf:
                more, to, closed = self._recv_n(len(buf) + 1, bytes(buf), deadline)
                if to or closed:
                    return bytes(out), b"", to, closed
                buf = bytearray(more)
            line, _, buf = bytes(buf).partition(b"\r\n")
            buf = bytearray(buf)
            size_token = line.split(b";")[0].strip()
            try:
                size = int(size_token, 16)
            except ValueError:
                return bytes(out), bytes(buf), False, False
            if size == 0:
                # consume the trailer section up to and including the terminating
                # blank line, then whatever remains is the next response.
                while True:
                    while b"\r\n" not in buf:
                        more, to, closed = self._recv_n(len(buf) + 1, bytes(buf),
                                                        deadline)
                        if to or closed:
                            return bytes(out), bytes(buf), to, closed
                        buf = bytearray(more)
                    tline, _, rem = bytes(buf).partition(b"\r\n")
                    buf = bytearray(rem)
                    if tline == b"":  # blank line ends the chunked message
                        break
                return bytes(out), bytes(buf), False, False
            need = size + 2  # data + CRLF
            while len(buf) < need:
                more, to, closed = self._recv_n(need, bytes(buf), deadline)
                buf = bytearray(more)
                if to or closed:
                    return bytes(out), b"", to, closed
            out += buf[:size]
            buf = buf[need:]

    def _recv_until_close(self, prebuf: bytes, deadline: float):
        buf = bytearray(prebuf)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(buf), True, False
            r, _, _ = select.select([self.sock], [], [], remaining)
            if not r:
                return bytes(buf), True, False
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                return bytes(buf), True, False
            except OSError:
                return bytes(buf), False, True
            if not chunk:
                return bytes(buf), False, False
            buf += chunk


def send_once(target: Target, data: bytes, timeout: float = 5.0,
              verify: bool = False) -> Response:
    """Open a fresh connection, send `data`, read one response, close."""
    with Connection(target, timeout=timeout, verify=verify) as conn:
        conn.send(data)
        return conn.read_response()
