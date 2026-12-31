def app(environ, start_response):
    path = environ.get("PATH_INFO", "")
    method = environ.get("REQUEST_METHOD", "")
    # drain any request body so the worker stays in sync
    try:
        n = int(environ.get("CONTENT_LENGTH", 0) or 0)
    except ValueError:
        n = 0
    if n:
        environ["wsgi.input"].read(n)
    body = f"gunicorn2004 backend: {method} {path}\n".encode()
    start_response("200 OK", [("Content-Type", "text/plain"),
                              ("Content-Length", str(len(body)))])
    return [body]
