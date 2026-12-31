"""Configurable naive reverse proxy for the smugit lab (the FRONT hop).

Reads each request from the client, FRAMES it by this front's policy to decide
request boundaries, and FORWARDS the original bytes VERBATIM to one persistent
keep-alive back-end connection. Because it forwards verbatim and the back-end
re-frames the continuous stream by ITS own policy, a front/back framing
disagreement produces a genuine, exploitable desync. Intentionally vulnerable;
lab use only.

Env:
  FRONT_FRAME  cl        -> frame body by Content-Length only (ignore TE)   => CL.* fronts
               te_substr -> chunked if TE value CONTAINS 'chunked' (lenient) => WAF-ish
               te_exact  -> chunked only if TE value EXACTLY 'chunked'
               te_token  -> chunked if a comma token == 'chunked'
  CL_PICK      first|last  which Content-Length wins when duplicated (default first)
  INJECT_HEADERS  comma list 'Name: Value' the front appends to every forwarded
                  request (e.g. 'X-Internal: 1' for ACL, XFF for reveal-rewrite)
  STRIP_TE     if '1', remove Transfer-Encoding before forwarding (a normalizing
               front; makes TE-based desync SAFE) - for negative controls
  CONN_MODE    ''              normal
               route_first     first-request routing: a FRESH conn with an unknown
                               Host is 421'd, but a reused conn serves any Host
                               (routing pinned to the 1st request's Host)
               validate_first  first-request validation: /admin is 403'd only when
                               it is the FIRST request on the connection
  ALLOW_HOST   the only Host accepted fresh (CONN_MODE=route_first); default from
               the first seen request
  BACKEND_HOST / BACKEND_PORT
"""
import os
import socket
import threading

FRONT_FRAME = os.environ.get("FRONT_FRAME", "cl")
CL_PICK = os.environ.get("CL_PICK", "first")
STRIP_TE = os.environ.get("STRIP_TE") == "1"
# WAF-style front rule: 403 any request the FRONT parses whose path matches one of
# these prefixes. A request hidden inside a chunk (obfuscation desync) is never
# parsed by the front, so it bypasses this - the WAF-bypass demonstration.
WAF_BLOCK = [p for p in os.environ.get("WAF_BLOCK", "").split(",") if p.strip()]
CONN_MODE = os.environ.get("CONN_MODE", "")
ALLOW_HOST = os.environ.get("ALLOW_HOST", "")
INJECT = [h for h in os.environ.get("INJECT_HEADERS", "").split(",") if h.strip()]
BACKEND = (os.environ.get("BACKEND_HOST", "labback"),
           int(os.environ.get("BACKEND_PORT", "9000")))


def read_headers(f):
    blob = bytearray()
    while b"\r\n\r\n" not in blob:
        b = f.read(1)
        if not b:
            return None
        blob += b
    return bytes(blob)


def header_values(header_blob, name):
    out = []
    for line in header_blob.split(b"\r\n"):
        if b":" in line:
            n, _, v = line.partition(b":")
            if n.strip().lower() == name:
                out.append(v.strip())
    return out


def content_length(header_blob):
    vals = header_values(header_blob, b"content-length")
    if not vals:
        return 0
    pick = vals[0] if CL_PICK == "first" else vals[-1]
    try:
        return int(pick.strip())
    except ValueError:
        return 0


def te_chunked(header_blob):
    vals = header_values(header_blob, b"transfer-encoding")
    if not vals:
        return False
    low = b",".join(vals).strip().lower()
    if FRONT_FRAME == "cl":
        return False
    if FRONT_FRAME == "te_substr":
        return b"chunked" in low
    if FRONT_FRAME == "te_exact":
        return low == b"chunked"
    if FRONT_FRAME == "te_token":
        return any(t.strip() == b"chunked" for t in low.split(b","))
    return False


def read_chunked_raw(f):
    """Read a chunked body and return the RAW bytes consumed (verbatim)."""
    out = bytearray()
    while True:
        size_line = f.readline()
        if not size_line:
            break
        out += size_line
        try:
            n = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if n == 0:
            out += f.readline()  # trailing CRLF
            break
        data = f.read(n + 2)  # data + CRLF
        out += data
    return bytes(out)


def inject_into(head):
    """Append INJECT headers (and conn-mode markers) before the blank line."""
    extra = list(INJECT)
    if not extra:
        return head
    hb, sep, rest = head.partition(b"\r\n\r\n")
    add = b"".join(b"\r\n" + h.strip().encode() for h in extra)
    return hb + add + sep + rest


def host_of(head):
    v = header_values(head.split(b"\r\n\r\n", 1)[0], b"host")
    return v[0] if v else b""


def path_of(head):
    start = head.split(b"\r\n", 1)[0]
    parts = start.split(b" ")
    return parts[1] if len(parts) > 1 else b"/"


def handle(client):
    try:
        back = socket.create_connection(BACKEND, timeout=10)
    except OSError:
        client.close()
        return
    cf = client.makefile("rb")
    bf = back.makefile("rb")
    first = True
    pinned_host = ALLOW_HOST.encode() if ALLOW_HOST else None
    try:
        while True:
            head = read_headers(cf)
            if head is None:
                break
            hb = head.split(b"\r\n\r\n", 1)[0]

            # --- WAF rule: block protected paths the FRONT actually parses ---
            if WAF_BLOCK:
                pth = path_of(head).split(b"?")[0]
                if any(pth.startswith(b.encode()) for b in WAF_BLOCK):
                    # still consume the body so framing stays in sync
                    if not STRIP_TE and te_chunked(hb):
                        read_chunked_raw(cf)
                    else:
                        cf.read(content_length(hb))
                    client.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                                   b"Content-Length: 18\r\n"
                                   b"Connection: keep-alive\r\n\r\n"
                                   b"WAF: blocked path\n")
                    first = False
                    continue

            # --- connection-state quirks (first-request only checks) ---
            if CONN_MODE == "route_first":
                h = host_of(head)
                if first:
                    pinned_host = pinned_host or h
                    if pinned_host and h and h != pinned_host:
                        client.sendall(b"HTTP/1.1 421 Misdirected Request\r\n"
                                       b"Content-Length: 0\r\n"
                                       b"Connection: keep-alive\r\n\r\n")
                        first = False
                        continue
                # reused conn: do NOT re-validate Host (pin to first request)
            elif CONN_MODE == "validate_first":
                if first and path_of(head).split(b"?")[0].startswith(b"/admin"):
                    client.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                                   b"Content-Length: 0\r\n"
                                   b"Connection: keep-alive\r\n\r\n")
                    first = False
                    continue
                # 2nd+ request: path not re-validated

            if STRIP_TE:
                # robust normaliser: drop any header whose NAME (trimmed of leading/
                # trailing whitespace) is transfer-encoding, so leading-space/tab/
                # case obfuscations are all stripped before CL-framing + forwarding.
                def _is_te(l):
                    return l.partition(b":")[0].strip().lower() == b"transfer-encoding"
                lines = [l for l in hb.split(b"\r\n") if not _is_te(l)]
                hb = b"\r\n".join(lines)
                head = hb + b"\r\n\r\n"

            # frame body by the FRONT policy, capturing raw bytes to forward
            if not STRIP_TE and te_chunked(hb):
                body = read_chunked_raw(cf)
            else:
                body = cf.read(content_length(hb))

            fwd = inject_into(head) + body
            back.sendall(fwd)
            resp = read_one_response(bf)
            if resp is None:
                break
            client.sendall(resp)
            first = False
    except OSError:
        pass
    finally:
        client.close()
        back.close()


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
        out += read_chunked_raw(bf)
    elif cl:
        out += bf.read(cl)
    return bytes(out)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 80))
    s.listen(100)
    print(f"labproxy FRONT_FRAME={FRONT_FRAME} CL_PICK={CL_PICK} "
          f"CONN_MODE={CONN_MODE!r} STRIP_TE={STRIP_TE} -> {BACKEND}", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
