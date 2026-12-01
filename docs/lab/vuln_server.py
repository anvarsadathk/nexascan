# Intentionally vulnerable local demo target (dummy values only). Binds to 127.0.0.1.
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        o = self.headers.get("Origin")
        if o:
            self.send_header("Access-Control-Allow-Origin", o)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def do_OPTIONS(self): self._send(200, extra={"Allow": "GET,POST,PUT,DELETE,TRACE,OPTIONS"})
    do_HEAD = lambda self: self._send(200)
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/":
            self._send(200, b'<a href="/search?q=a">s</a><a href="/item?id=1">i</a><a href="/go?next=/">g</a><script src="/static/main.js"></script>',
                       extra={"Set-Cookie": "sid=demo123"})
        elif u.path == "/.env": self._send(200, b"DB_PASSWORD=demo-not-real\nAPP_ENV=lab\n", "text/plain")
        elif u.path == "/search": self._send(200, ("<p>results for %s</p>" % q.get("q", [""])[0]).encode())
        elif u.path == "/go":
            self.send_response(302); self.send_header("Location", q.get("next", ["/"])[0]); self.end_headers()
        elif u.path == "/item":
            v = q.get("id", [""])[0]
            self._send(500 if "'" in v else 200, b"You have an error in your SQL syntax near ''" if "'" in v else b"item")
        elif u.path == "/static/main.js": self._send(200, b'var k="AKIAIOSFODNN7EXAMPLE";', "application/javascript")
        else: self._send(404, b"nf")
HTTPServer(("127.0.0.1", 8765), H).serve_forever()
