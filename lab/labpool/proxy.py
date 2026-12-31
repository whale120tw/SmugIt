"""Connection-POOLING CL-framing front for the coerce / request-capture labs.

Unlike labproxy (one back-end connection per client), this keeps a SHARED pool
of back-end connections reused across ALL clients. That is what makes victim
coercion / request capture possible: an attacker smuggles a DANGLING request that
is left half-read on a pooled back-end connection; the NEXT client to reuse that
connection (the admin bot) completes it with its own cookie/headers, so the
back-end executes the smuggled privileged request as the victim.

Frames by Content-Length only (CL.TE desync vs a TE-honouring back-end), forwards
verbatim, and reads one response per forward with a short timeout - on timeout
(the back-end is waiting for a dangling request to be completed) the connection
goes back into the pool still half-read, so the next client completes it.
Intentionally vulnerable; lab use only.
"""
import os
import queue
import socket
import threading

BACKEND = (os.environ.get("BACKEND_HOST", "labback"),
           int(os.environ.get("BACKEND_PORT", "9000")))
POOL_SIZE = int(os.environ.get("POOL_SIZE", "1"))
READ_TIMEOUT = float(os.environ.get("READ_TIMEOUT", "0.6"))

_pool = queue.Queue()


def _new_backend():
    s = socket.create_connection(BACKEND, timeout=10)
    return s, s.makefile("rb")


def _get_conn():
    try:
        return _pool.get_nowait()
    except queue.Empty:
        return _new_backend()


def read_headers(f):
    blob = bytearray()
    while b"\r\n\r\n" not in blob:
        b = f.read(1)
        if not b:
            return None
        blob += b
    return bytes(blob)


def content_length(hb):
    for line in hb.split(b"\r\n"):
        if b":" in line:
            n, _, v = line.partition(b":")
            if n.strip().lower() == b"content-length":
                try:
                    return int(v.strip())
                except ValueError:
                    return 0
    return 0


def read_one_response(bf, timeout):
    bf_sock = bf
    # read a full response with a deadline; return (bytes|None, timed_out)
    import select
    sock = _sock_of(bf)
    blob = bytearray()
    while b"\r\n\r\n" not in blob:
        r, _, _ = select.select([sock], [], [], timeout)
        if not r:
            return (bytes(blob) if blob else None), True
        b = sock.recv(1)
        if not b:
            return (bytes(blob) if blob else None), False
        blob += b
    hb = bytes(blob).split(b"\r\n\r\n", 1)[0]
    out = bytearray(blob)
    rest = bytes(blob).split(b"\r\n\r\n", 1)[1]
    cl = content_length(hb)
    need = cl - len(rest)
    while need > 0:
        r, _, _ = select.select([sock], [], [], timeout)
        if not r:
            return bytes(out), True
        d = sock.recv(min(65536, need))
        if not d:
            break
        out += d
        need -= len(d)
    return bytes(out), False


_sockmap = {}


def _sock_of(bf):
    return _sockmap[id(bf)]


def handle(client):
    cf = client.makefile("rb")
    try:
        while True:
            head = read_headers(cf)
            if head is None:
                break
            hb = head.split(b"\r\n\r\n", 1)[0]
            body = cf.read(content_length(hb))
            fwd = head + body
            bs, bf = _get_conn()
            _sockmap[id(bf)] = bs
            try:
                bs.sendall(fwd)
                resp, timed_out = read_one_response(bf, READ_TIMEOUT)
            except OSError:
                try:
                    bs.close()
                except OSError:
                    pass
                break
            if resp:
                try:
                    client.sendall(resp)
                except OSError:
                    _pool.put((bs, bf))
                    break
            else:
                # no response yet: the back-end is waiting for a dangling request
                # to be completed by a later client. Give this client a benign reply
                # and return the (half-read) connection to the POOL so the next
                # client completes the smuggled request.
                try:
                    client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                                   b"Connection: keep-alive\r\n\r\n")
                except OSError:
                    pass
            _pool.put((bs, bf))
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def main():
    for _ in range(POOL_SIZE):
        try:
            _pool.put(_new_backend())
        except OSError:
            pass
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 80))
    s.listen(200)
    print(f"labpool (shared pool={POOL_SIZE}) CL-framing -> {BACKEND}", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
