"""Configurable HTTP/2 (cleartext h2c, prior-knowledge) downgrading front-end.

smugit's raw h2 client speaks prior-knowledge h2c over a cleartext socket
(it sends the HTTP/2 preface directly, no TLS/ALPN). This front accepts that,
reconstructs an HTTP/1.1 request per stream, and forwards it over ONE persistent
keep-alive back-end connection, reading exactly ONE response per forwarded
request and routing it to the stream in send order.

Because it reads exactly one back-end response per stream, a smuggled extra
request (H2.CL body, injected H2.TE, or a CRLF-split value) produces an extra
back-end response that shifts onto the NEXT stream -> the classic
"every second request gets the smuggled response" downgrade desync.

Env DOWNGRADE controls how vulnerable the reconstruction is:
  trust_cl   forward the client's content-length header VERBATIM + body  => H2.CL
  fwd_te     forward an injected transfer-encoding header VERBATIM        => H2.TE
  raw_value  forward header VALUES verbatim (do not strip CR/LF)          => H2.CRLF
  (comma-combine, e.g. 'trust_cl,fwd_te,raw_value' = all; default all)
A hardened front would recompute Content-Length, drop TE, and reject CR/LF.
Env SAFE=1 makes it hardened (negative control).
"""
import os
import socket
import threading

import h2.config
import h2.connection
import h2.events

BACKEND = (os.environ.get("BACKEND_HOST", "labback"),
           int(os.environ.get("BACKEND_PORT", "9000")))
MODES = set(m.strip() for m in os.environ.get(
    "DOWNGRADE", "trust_cl,fwd_te,raw_value").split(",") if m.strip())
SAFE = os.environ.get("SAFE") == "1"
if SAFE:
    MODES = set()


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
    """Build an HTTP/1.1 request from h2 (pseudo)headers + body, honouring MODES."""
    method = path = authority = scheme = None
    regular = []  # (name, value) preserving order
    for n, v in headers:
        n = n.decode() if isinstance(n, bytes) else n
        v = v.decode("latin1") if isinstance(v, bytes) else v
        if n == ":method":
            method = v
        elif n == ":path":
            path = v
        elif n == ":authority":
            authority = v
        elif n == ":scheme":
            scheme = v
        elif n.startswith(":"):
            pass
        else:
            regular.append((n, v))
    method = method or "GET"
    path = path or "/"
    lines = [f"{method} {path} HTTP/1.1"]
    lines.append(f"Host: {authority or BACKEND[0]}")
    has_cl = False
    for n, v in regular:
        ln = n.lower()
        if ln == "content-length":
            if "trust_cl" in MODES:
                lines.append(f"Content-Length: {v}")  # VERBATIM (vulnerable)
                has_cl = True
            continue
        if ln == "transfer-encoding":
            if "fwd_te" in MODES:
                lines.append(f"Transfer-Encoding: {v}")  # forwarded (vulnerable)
            continue
        if ("\r" in v or "\n" in v):
            if "raw_value" in MODES:
                lines.append(f"{n}: {v}")  # CR/LF kept -> request splitting
            else:
                v2 = v.replace("\r", "").replace("\n", "")
                lines.append(f"{n}: {v2}")
            continue
        lines.append(f"{n}: {v}")
    # hardened / no trust_cl: compute a correct CL so the body can't smuggle
    if not has_cl and body is not None:
        lines.append(f"Content-Length: {len(body)}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")
    return raw + (body or b"")


def handle(client):
    try:
        back = socket.create_connection(BACKEND, timeout=10)
    except OSError:
        client.close()
        return
    bf = back.makefile("rb")
    cfg = h2.config.H2Configuration(client_side=False,
                                    validate_inbound_headers=False,
                                    normalize_inbound_headers=False)
    conn = h2.connection.H2Connection(config=cfg)
    streams = {}  # sid -> {"headers":..., "body":bytearray, "ended":bool}
    order = []    # sids ready to forward, in arrival order
    started = False
    client.settimeout(30)
    try:
        while True:
            data = client.recv(65536)
            if not data:
                break
            if not started:
                conn.initiate_connection()
                client.sendall(conn.data_to_send())
                started = True
            events = conn.receive_data(data)
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    streams[ev.stream_id] = {"headers": ev.headers,
                                             "body": bytearray(), "ended": False}
                elif isinstance(ev, h2.events.DataReceived):
                    st = streams.get(ev.stream_id)
                    if st is not None:
                        st["body"] += ev.data
                        conn.acknowledge_received_data(len(ev.data), ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    st = streams.get(ev.stream_id)
                    if st is not None and not st["ended"]:
                        st["ended"] = True
                        order.append(ev.stream_id)
            client.sendall(conn.data_to_send())
            # forward ready streams in order, one back-end response each
            while order:
                sid = order.pop(0)
                st = streams.get(sid)
                if st is None:
                    continue
                req = reconstruct(st["headers"], bytes(st["body"]))
                try:
                    back.sendall(req)
                    resp = read_one_response(bf)
                except OSError:
                    resp = None
                if resp is None:
                    resp = (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                # parse status + body to emit as h2
                head, _, rbody = resp.partition(b"\r\n\r\n")
                status = 502
                try:
                    status = int(head.split(b"\r\n")[0].split(b" ")[1])
                except Exception:
                    pass
                conn.send_headers(sid, [(":status", str(status)),
                                        ("content-length", str(len(rbody)))])
                conn.send_data(sid, rbody, end_stream=True)
                client.sendall(conn.data_to_send())
    except Exception:
        pass
    finally:
        try:
            client.close()
        finally:
            back.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 80))
    s.listen(100)
    print(f"labh2front (h2c) MODES={MODES or 'HARDENED'} -> {BACKEND}", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
