"""Victim 'admin bot': periodically sends an authenticated request through the
front, so a smuggled dangling request on a pooled back-end connection gets
completed with the admin's cookie (the coercion victim)."""
import os
import socket
import time

FRONT = (os.environ.get("FRONT_HOST", "front-coerce"),
         int(os.environ.get("FRONT_PORT", "80")))
COOKIE = os.environ.get("ADMIN_COOKIE", "admin=SECRETADMIN")
PATH = os.environ.get("BOT_PATH", "/")
INTERVAL = float(os.environ.get("INTERVAL", "0.5"))


def main():
    print(f"adminbot -> {FRONT} every {INTERVAL}s cookie={COOKIE}", flush=True)
    req = (f"GET {PATH} HTTP/1.1\r\nHost: {FRONT[0]}\r\n"
           f"Cookie: {COOKIE}\r\nConnection: keep-alive\r\n\r\n").encode()
    while True:
        try:
            s = socket.create_connection(FRONT, timeout=5)
            s.sendall(req)
            s.settimeout(3)
            try:
                s.recv(4096)
            except OSError:
                pass
            s.close()
        except OSError:
            pass
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
