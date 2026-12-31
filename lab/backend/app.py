"""Shared upstream backend for the smugit lab.

HTTP/1.1, keep-alive, reflects the request line + a marker so that a *smuggled*
request shows up distinctly in a later response. Parses Content-Length for
bodies. Deliberately plain: desync in the Docker stacks comes from the
front-end/back-end disagreement, not from this app.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARKER = "X-Backend: smugit-lab-backend"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "smugit-lab-backend/1.0"

    def _reflect(self):
        cl = int(self.headers.get("Content-Length", 0) or 0)
        body_in = self.rfile.read(cl) if cl else b""
        body = (f"backend reached: {self.command} {self.path}\n"
                f"body_len={len(body_in)}\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Backend", "smugit-lab-backend")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = _reflect

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), H).serve_forever()
