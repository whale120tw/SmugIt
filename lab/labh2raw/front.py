"""Raw-frame HTTP/2 (cleartext h2c, prior-knowledge) downgrading front.

Built directly on hyperframe + hpack (NOT hyper-h2) so it does NOT enforce
content-length against the DATA length. That is the whole point: a real H2.CL
front forwards the DATA body regardless of a `content-length: 0` header, so a
smuggled HTTP/1 request in the body reaches the back-end. hyper-h2 rejects such a
request (InvalidBodyLengthError), which is why a hyper-h2 front cannot emulate
H2.CL - this one can.

It downgrades each stream to HTTP/1.1 and forwards over ONE persistent back-end
connection, reading exactly ONE response per stream in arrival order, so a
smuggled extra response shifts onto the next stream (the H2.CL/H2.TE desync).
Intentionally vulnerable; lab use only.
"""
import os
import socket
import struct
import threading

from hpack import Decoder, Encoder
from hyperframe.frame import (DataFrame, Frame, GoAwayFrame, HeadersFrame,
                              PingFrame, RstStreamFrame, SettingsFrame,
                              WindowUpdateFrame)

BACKEND = (os.environ.get("BACKEND_HOST", "labback"),
           int(os.environ.get("BACKEND_PORT", "9000")))
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def read_one_response(bf):
    blob = bytearray()
    while b"\r\n\r\n" not in blob:
        b = bf.read(1)
        if not b:
            return None
        blob += b
    hb = bytes(blob).split(b"\r\n\r\n", 1)[0]
    out = bytearray(blob)
    cl = 0
    chunked = False
    for line in hb.split(b"\r\n"):
        if b":" in line:
            n, _, v = line.partition(b":")
            if n.strip().lower() == b"content-length":
                try:
                    cl = int(v.strip())
                except ValueError:
                    cl = 0
            if n.strip().lower() == b"transfer-encoding" and b"chunked" in v.lower():
                chunked = True
    if chunked:
        while True:
            sz = bf.readline()
            out += sz
            try:
                n = int(sz.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                break
            if n == 0:
                out += bf.readline()
                break
            out += bf.read(n + 2)
    elif cl:
        out += bf.read(cl)
    return bytes(out)


def reconstruct(headers, body):
    method = path = authority = None
    regular = []
    for n, v in headers:
        n = n.decode() if isinstance(n, bytes) else n
        v = v.decode("latin1") if isinstance(v, bytes) else v
        if n == ":method":
            method = v
        elif n == ":path":
            path = v
        elif n == ":authority":
            authority = v
        elif n.startswith(":"):
            pass
        else:
            regular.append((n, v))
    lines = [f"{method or 'GET'} {path or '/'} HTTP/1.1",
             f"Host: {authority or BACKEND[0]}"]
    for n, v in regular:
        # VULNERABLE downgrade: forward content-length / transfer-encoding / CR-LF
        # values VERBATIM, and NEVER recompute a length from the actual body.
        lines.append(f"{n}: {v}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")
    return raw + (body or b"")


class H2Conn:
    def __init__(self, sock):
        self.sock = sock
        self.dec = Decoder()
        self.enc = Encoder()
        self.streams = {}   # sid -> {"headers":[], "body":bytearray, "ended":bool}
        self.order = []
        try:
            back = socket.create_connection(BACKEND, timeout=10)
        except OSError:
            back = None
        self.back = back
        self.bf = back.makefile("rb") if back else None

    def send_frame(self, frame):
        self.sock.sendall(frame.serialize())

    def run(self):
        sock = self.sock
        # read + verify preface
        buf = bytearray()
        sock.settimeout(30)
        while len(buf) < len(PREFACE):
            d = sock.recv(len(PREFACE) - len(buf))
            if not d:
                return
            buf += d
        if bytes(buf) != PREFACE:
            return
        # our SETTINGS (large initial window so the client can send bodies freely)
        s = SettingsFrame(0)
        s.settings = {SettingsFrame.INITIAL_WINDOW_SIZE: 16777215,
                      SettingsFrame.MAX_FRAME_SIZE: 16384}
        self.send_frame(s)
        # bump the connection flow-control window
        wu = WindowUpdateFrame(0)
        wu.window_increment = 16711681
        self.send_frame(wu)

        data = bytearray()
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
            while len(data) >= 9:
                try:
                    frame, length = Frame.parse_frame_header(memoryview(data[:9]))
                except Exception:
                    return
                if len(data) < 9 + length:
                    break
                body = bytes(data[9:9 + length])
                del data[:9 + length]
                try:
                    frame.parse_body(memoryview(body))
                except Exception:
                    continue
                self.handle_frame(frame)
            self.flush_ready()

    def handle_frame(self, frame):
        if isinstance(frame, SettingsFrame):
            if 'ACK' not in frame.flags:
                ack = SettingsFrame(0)
                ack.flags.add('ACK')
                self.send_frame(ack)
            return
        if isinstance(frame, PingFrame):
            if 'ACK' not in frame.flags:
                p = PingFrame(0)
                p.flags.add('ACK')
                p.opaque_data = frame.opaque_data
                self.send_frame(p)
            return
        if isinstance(frame, (GoAwayFrame,)):
            return
        if isinstance(frame, WindowUpdateFrame):
            return
        if isinstance(frame, HeadersFrame):
            sid = frame.stream_id
            hdrs = self.dec.decode(frame.data)
            st = self.streams.setdefault(
                sid, {"headers": [], "body": bytearray(), "ended": False})
            st["headers"] = hdrs
            if 'END_STREAM' in frame.flags and not st["ended"]:
                st["ended"] = True
                self.order.append(sid)
            return
        if isinstance(frame, DataFrame):
            sid = frame.stream_id
            st = self.streams.get(sid)
            if st is not None:
                st["body"] += frame.data
                # (DELIBERATELY no content-length enforcement)
            if 'END_STREAM' in frame.flags and st is not None and not st["ended"]:
                st["ended"] = True
                self.order.append(sid)
            return
        if isinstance(frame, RstStreamFrame):
            return

    def flush_ready(self):
        while self.order:
            sid = self.order.pop(0)
            st = self.streams.get(sid)
            if st is None:
                continue
            resp = None
            if self.bf is not None:
                req = reconstruct(st["headers"], bytes(st["body"]))
                try:
                    self.back.sendall(req)
                    resp = read_one_response(self.bf)
                except OSError:
                    resp = None
            if resp is None:
                resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
            head, _, rbody = resp.partition(b"\r\n\r\n")
            status = "502"
            try:
                status = head.split(b"\r\n")[0].split(b" ")[1].decode()
            except Exception:
                pass
            hblock = self.enc.encode([(":status", status),
                                      ("content-length", str(len(rbody)))])
            hf = HeadersFrame(sid)
            hf.data = hblock
            hf.flags.add('END_HEADERS')
            if not rbody:
                hf.flags.add('END_STREAM')
            self.send_frame(hf)
            if rbody:
                # chunk DATA to <= max frame size
                off = 0
                while off < len(rbody):
                    piece = rbody[off:off + 16384]
                    off += len(piece)
                    df = DataFrame(sid)
                    df.data = piece
                    if off >= len(rbody):
                        df.flags.add('END_STREAM')
                    self.send_frame(df)

    def close(self):
        try:
            self.sock.close()
        finally:
            if self.back:
                self.back.close()


def handle(sock):
    c = H2Conn(sock)
    try:
        c.run()
    except Exception:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 80))
    s.listen(100)
    print(f"labh2raw (raw h2c, NO content-length enforcement) -> {BACKEND}",
          flush=True)
    while True:
        cs, _ = s.accept()
        threading.Thread(target=handle, args=(cs,), daemon=True).start()


if __name__ == "__main__":
    main()
