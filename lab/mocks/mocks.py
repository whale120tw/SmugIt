"""Deterministic single-process mocks for calibrating smugit's oracle without a
real two-hop stack. Each mode exhibits one parsing behaviour on purpose.

    python mocks.py te   8100   # honor Transfer-Encoding, ignore CL (CL.TE-ish)
    python mocks.py cl   8101   # honor Content-Length, ignore TE (TE.CL-ish)
    python mocks.py cl0  8102   # treat body as 0 for GET (CL.0)

These are NOT real smuggling (single hop); they just drive the detector so you
can confirm timing/stall logic deterministically.
"""
import socket
import sys
import threading


def serve(mode: str, port: int):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(50)
    print(f"mock[{mode}] on 127.0.0.1:{port}", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, mode), daemon=True).start()


def handle(conn, mode):
    conn.settimeout(30)
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                return
            method = line.split(b" ")[0]
            headers = {}
            while True:
                h = f.readline()
                if h in (b"\r\n", b"\n", b""):
                    break
                k, _, v = h.partition(b":")
                headers[k.strip().lower()] = v.strip()
            te = b"chunked" in headers.get(b"transfer-encoding", b"")
            cl = headers.get(b"content-length")
            use_te = (mode == "te" and te) or (mode == "cl0" and False)
            if mode == "cl0" and method == b"GET":
                pass  # body ignored
            elif use_te:
                _read_chunked(f)  # may block on incomplete body -> stall
            elif cl is not None:
                f.read(int(cl))
            body = b"mock ok\n"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                         b"Connection: keep-alive\r\n\r\n%s" % (len(body), body))
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _read_chunked(f):
    while True:
        sz = f.readline()
        if not sz:
            return
        try:
            n = int(sz.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            n = 0
        if n == 0:
            f.readline()
            return
        f.read(n)
        f.readline()


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "te"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8100
    serve(mode, port)
