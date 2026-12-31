"""Complete wire recorder — the "keep the full packets" feature.

When `--record <dir>` is given, smugit writes EVERY request it sends and EVERY
response it reads, raw bytes verbatim, to disk. The point is forensic review:
request-smuggling verdicts hinge on subtle positional signals, and some black-box
fronts (e.g. an old HAProxy that races between serving the victim and dropping the
connection) are genuinely non-deterministic. Rather than over-fitting the auto
classifier to such a case, we keep the ground-truth wire log so a human can open
it and judge — exactly what Burp's HTTP history is for.

Design contract:
  * Purely additive. The recorder NEVER influences detection. The only hooks are
    in core.Connection.send / read_response, and when no recorder is installed
    they short-circuit on a single `is None` check, so a normal run pays nothing.
  * Lossless. Packet bytes are written verbatim; each data block's header states
    its exact byte length, so the bytes that belong to the packet are unambiguous
    (the newline before the next header is a separator, not part of the packet).

Layout of the --record dir:
  transcript.http   the complete wire log. Lines beginning
                      '### '  annotations (probe / verdict / section boundaries)
                      '>>> '  a block of bytes we SENT
                      '<<< '  a block of bytes we RECEIVED
                    introduce the raw bytes that follow them.
  index.jsonl       one JSON object per event (send / recv / mark): sequence
                    number, connection id and a compact summary — grep/jq-friendly
                    for locating a packet in transcript.http.
"""
from __future__ import annotations

import json
import os
import threading
import time


def _enc(s: str) -> bytes:
    return s.encode("latin1", "replace")


class Recorder:
    def __init__(self, directory: str, target: str = "", cmd: str = "") -> None:
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0
        self._closed = False
        self.transcript_path = os.path.join(directory, "transcript.http")
        self.index_path = os.path.join(directory, "index.jsonl")
        self._t = open(self.transcript_path, "wb")
        self._i = open(self.index_path, "wb")
        started = time.strftime("%Y-%m-%d %H:%M:%S")
        self._t.write(_enc(
            "# smugit transcript — complete wire log (every request + response, "
            "raw bytes verbatim)\n"
            f"# target : {target}\n"
            f"# command: {cmd}\n"
            f"# started: {started}\n"
            "# legend : '>>> SENT' bytes we sent · '<<< RECV' bytes received · "
            "'### ' annotation.\n"
            "#          Each data block header states its exact byte length.\n\n"))
        self._t.flush()

    # -- internals -------------------------------------------------------- #
    def _next(self) -> int:
        self._seq += 1
        return self._seq

    def _index(self, obj: dict) -> None:
        self._i.write(_enc(json.dumps(obj, ensure_ascii=False)) + b"\n")
        self._i.flush()

    def _block(self, header: str, payload: bytes = b"") -> None:
        # A leading newline guarantees this header starts its own line even when the
        # previous packet's bytes did not end in one.
        self._t.write(b"\n" + _enc(header) + b"\n")
        if payload:
            self._t.write(payload)
        self._t.flush()

    # -- hooks called from core.Connection -------------------------------- #
    def on_send(self, cid: int, data: bytes) -> None:
        if self._closed:
            return
        with self._lock:
            seq = self._next()
            self._block(f">>> SENT conn={cid} seq={seq} len={len(data)}", data)
            self._index({"seq": seq, "t": round(time.time(), 3), "dir": "send",
                         "conn": cid, "len": len(data)})

    def on_recv(self, cid: int, resp) -> None:
        if self._closed:
            return
        raw = getattr(resp, "raw", b"") or b""
        with self._lock:
            seq = self._next()
            status = getattr(resp, "status", None)
            body = getattr(resp, "body", b"") or b""
            timed_out = bool(getattr(resp, "timed_out", False))
            closed = bool(getattr(resp, "closed", False))
            elapsed = float(getattr(resp, "elapsed", 0.0) or 0.0)
            self._block(
                f"<<< RECV conn={cid} seq={seq} status={status} "
                f"len={len(raw)} body={len(body)} timed_out={timed_out} "
                f"closed={closed} elapsed={elapsed:.3f}", raw)
            self._index({"seq": seq, "t": round(time.time(), 3), "dir": "recv",
                         "conn": cid, "status": status, "len": len(raw),
                         "body": len(body), "timed_out": timed_out,
                         "closed": closed, "elapsed": round(elapsed, 3)})

    def mark(self, text: str) -> None:
        if self._closed:
            return
        with self._lock:
            seq = self._next()
            self._block(f"### {text}")
            self._index({"seq": seq, "t": round(time.time(), 3), "dir": "mark",
                         "text": text})

    # -- lifecycle -------------------------------------------------------- #
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._lock:
            try:
                self._t.write(_enc(
                    f"\n### recorded {self._seq} wire event(s); "
                    f"ended {time.strftime('%Y-%m-%d %H:%M:%S')}\n"))
                self._t.flush()
            finally:
                try:
                    self._t.close()
                finally:
                    self._i.close()
