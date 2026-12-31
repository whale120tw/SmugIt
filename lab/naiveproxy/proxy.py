"""Naive CL-framing reverse proxy for the smugit lab.

Frames each request by Content-Length ONLY (never Transfer-Encoding) and
forwards the bytes verbatim to the backend, preserving any TE header. Keep-alive
on both sides, one response relayed per forwarded request. Put this in front of
a TE-honoring backend (gunicorn 20.0.4) to get a genuine, exploitable CL.TE
desync. This is intentionally vulnerable; lab use only.
"""
import os
import socket
import threading

BACKEND = (os.environ.get("BACKEND_HOST", "gunicorn2004"),
           int(os.environ.get("BACKEND_PORT", "8000")))


def read_headers(f):
    blob = bytearray()
    while b"\r\n\r\n" not in blob:
        b = f.read(1)
        if not b:
            return None
        blob += b
    return bytes(blob)


def content_length(header_blob):
    for line in header_blob.split(b"\r\n"):
        if b":" in line:
            n, _, v = line.partition(b":")
            if n.strip().lower() == b"content-length":
                try:
                    return int(v.strip())
                except ValueError:
                    return 0
    return 0


def read_one_response(bf):
    head = read_headers(bf)
    if head is None:
        return None
    out = bytearray(head)
    hb = head.split(b"\r\n\r\n", 1)[0]
    te = any(l.lower().startswith(b"transfer-encoding") and b"chunked" in l.lower()
             for l in hb.split(b"\r\n"))
    cl = content_length(hb)
    if te:
        while True:
            size_line = bf.readline()
            out += size_line
            try:
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                break
            if size == 0:
                out += bf.readline()
                break
            data = bf.read(size + 2)
            out += data
    elif cl:
        out += bf.read(cl)
    return bytes(out)


def handle(client):
    try:
        back = socket.create_connection(BACKEND, timeout=10)
    except OSError:
        client.close()
        return
    cf = client.makefile("rb")
    bf = back.makefile("rb")
    try:
        while True:
            head = read_headers(cf)
            if head is None:
                break
            hb = head.split(b"\r\n\r\n", 1)[0]
            body = cf.read(content_length(hb))  # CL framing only
            back.sendall(head + body)
            resp = read_one_response(bf)
            if resp is None:
                break
            client.sendall(resp)
    except OSError:
        pass
    finally:
        client.close()
        back.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 80))
    s.listen(100)
    print(f"naive CL-proxy :80 -> {BACKEND}", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
