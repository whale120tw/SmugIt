"""Configurable HTTP/1.1 back-end for the smugit lab (two-hop desync targets).

One persistent keep-alive connection is read as a CONTINUOUS byte stream and
re-framed by this back-end's own policy - exactly the second hop of a real
request-smuggling chain. The front (labproxy / labh2front) forwards client bytes
verbatim; the desync arises when this back-end frames the stream differently from
the front.

Env:
  POLICY     cl        -> frame body by Content-Length only, IGNORE Transfer-Encoding
             te_substr -> chunked if TE value CONTAINS 'chunked' (lenient)
             te_exact  -> chunked only if TE value is EXACTLY 'chunked' (else CL)
             te_token  -> chunked if any comma token of TE == 'chunked'
  CL_PICK    first|last -> which Content-Length wins when duplicated (default last)
  CL0_PATHS  comma list of path prefixes where the body is ignored (CL treated 0)
             on GET/HEAD -> drives CL.0 scenarios
  NAME       banner/body tag (default labback)
  SECRET     text served ONLY on /admin and /flag (the thing a desync should reach)
  ADMIN_ONLY_FROM_FE  if '1', /admin requires header X-Internal: 1 (so only the
             front-end, which injects it, may reach it) - for reveal/ACL scenarios

Reflecting / stateful endpoints (for exploit modes):
  POST /store   stores the request body; GET /store returns the last stored body
                (request-capture read-back target)
  POST /reflect echoes the LAST body param value back in the response (reveal XSS)
  GET  /whoami  echoes every request header back (reveal front-end-injected hdrs)
"""
import os
import socket
import threading

POLICY = os.environ.get("POLICY", "cl")
CL_PICK = os.environ.get("CL_PICK", "last")
CL0_PATHS = [p for p in os.environ.get("CL0_PATHS", "").split(",") if p]
NAME = os.environ.get("NAME", "labback")
SECRET = os.environ.get("SECRET", "")
ADMIN_ONLY_FROM_FE = os.environ.get("ADMIN_ONLY_FROM_FE") == "1"
ADMIN_COOKIE = os.environ.get("ADMIN_COOKIE", "")  # value of Cookie admin=... a bot sends

_store_lock = threading.Lock()
_store = {"last": b""}
_state = {"promoted": False}   # set when /make_admin is reached WITH the admin cookie


def _te_is_chunked(values):
    """values: list of raw TE header values (bytes). Apply POLICY."""
    if not values:
        return False
    joined = b",".join(values)
    low = joined.strip().lower()
    if POLICY == "cl":
        return False
    if POLICY == "te_substr":
        return b"chunked" in low
    if POLICY == "te_exact":
        # exact single value 'chunked' (no obfuscation)
        return low == b"chunked"
    if POLICY == "te_token":
        return any(tok.strip() == b"chunked" for tok in low.split(b","))
    return b"chunked" in low


def _parse_headers(blob):
    lines = blob.split(b"\r\n")
    hdrs = []  # (lower-name, raw-value)
    for line in lines[1:]:
        if b":" in line:
            n, _, v = line.partition(b":")
            hdrs.append((n.strip().lower(), v.strip()))
    return lines[0], hdrs


def _get_all(hdrs, name):
    return [v for n, v in hdrs if n == name]


def _read_headers(f):
    blob = bytearray()
    while b"\r\n\r\n" not in blob:
        b = f.read(1)
        if not b:
            return None
        blob += b
    return bytes(blob).split(b"\r\n\r\n", 1)[0]


def _read_chunked(f):
    body = bytearray()
    while True:
        size_line = f.readline()
        if not size_line:
            return bytes(body)
        try:
            n = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return bytes(body)
        if n == 0:
            f.readline()  # trailing CRLF
            return bytes(body)
        body += f.read(n)
        f.readline()  # chunk CRLF


def _cl_value(hdrs):
    vals = _get_all(hdrs, b"content-length")
    if not vals:
        return None
    pick = vals[0] if CL_PICK == "first" else vals[-1]
    try:
        return int(pick.strip())
    except ValueError:
        return None


def _respond(conn, method, path, body_in, hdrs):
    p = path.split(b"?", 1)[0].decode("latin1", "replace")
    m = method.decode("latin1", "replace")

    # stateful endpoints
    if p == "/store" and m == "POST":
        with _store_lock:
            _store["last"] = body_in
        out = b"stored\n"
    elif p == "/store":
        with _store_lock:
            out = b"last-store:\n" + _store["last"]
    elif p == "/reflect":
        # echo the last body param value (reflected-XSS gadget)
        val = b""
        if b"=" in body_in:
            val = body_in.rsplit(b"=", 1)[-1]
        out = b"reflected: " + val + b"\n"
    elif p == "/whoami":
        # echo request headers (reveal front-end-injected headers)
        out = b"headers:\n" + b"".join(n + b": " + v + b"\r\n" for n, v in hdrs)
    elif p == "/make_admin":
        # privileged action: only succeeds when the ADMIN cookie is present (so it
        # must be driven by the victim admin bot, via coercion) - force-admin lab.
        cookie = b""
        for n, v in hdrs:
            if n == b"cookie":
                cookie = v
        if ADMIN_COOKIE and ADMIN_COOKIE.encode() in cookie:
            with _store_lock:
                _state["promoted"] = True
            out = b"make_admin: PROMOTED by admin\n"
        else:
            out = b"make_admin: denied (no admin cookie)\n"
    elif p == "/status":
        with _store_lock:
            out = (b"status: ADMIN_GRANTED " + SECRET.encode() + b"\n"
                   if _state["promoted"] else b"status: not admin\n")
    elif p in ("/admin", "/flag") or p.startswith("/admin"):
        if ADMIN_ONLY_FROM_FE and not any(
                n == b"x-internal" and v == b"1" for n, v in hdrs):
            body = b"forbidden (admin requires internal header)\n"
            _send(conn, 403, body)
            return
        out = (f"ADMIN AREA {m} {p}\n".encode()
               + (b"SECRET=" + SECRET.encode() + b"\n" if SECRET else b""))
    else:
        out = f"{NAME}: {m} {p}\nbody_len={len(body_in)}\n".encode()
    _send(conn, 200, out)


def _send(conn, status, body):
    reason = {200: "OK", 403: "Forbidden", 404: "Not Found"}.get(status, "OK")
    conn.sendall(
        f"HTTP/1.1 {status} {reason}\r\n".encode()
        + b"Content-Type: text/plain\r\n"
        + f"Content-Length: {len(body)}\r\n".encode()
        + f"Server: {NAME}/1.0\r\n".encode()
        + b"Connection: keep-alive\r\n\r\n"
        + body)


def handle(conn):
    conn.settimeout(30)
    f = conn.makefile("rb")
    try:
        while True:
            head = _read_headers(f)
            if head is None:
                return
            start, hdrs = _parse_headers(head)
            parts = start.split(b" ")
            method = parts[0] if parts else b"GET"
            path = parts[1] if len(parts) > 1 else b"/"
            te_vals = _get_all(hdrs, b"transfer-encoding")
            cl = _cl_value(hdrs)
            p = path.split(b"?", 1)[0]
            # CL.0: this back-end ignores the request body for these endpoints
            # (e.g. a static-file / redirect handler) regardless of method, so the
            # body is read as the START of the next request on the connection.
            cl0 = any(p.startswith(c.encode()) for c in CL0_PATHS)
            if cl0:
                body_in = b""  # body ignored for this endpoint (CL.0)
            elif _te_is_chunked(te_vals):
                body_in = _read_chunked(f)
            elif cl is not None:
                body_in = f.read(cl) if cl > 0 else b""
            else:
                body_in = b""
            _respond(conn, method, path, body_in, hdrs)
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9000))
    s.listen(100)
    print(f"labback POLICY={POLICY} CL_PICK={CL_PICK} CL0={CL0_PATHS} "
          f"on :9000", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
