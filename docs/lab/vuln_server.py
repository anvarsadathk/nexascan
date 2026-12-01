# Intentionally vulnerable local demo target (dummy values only). Binds to 127.0.0.1.
# NEVER expose beyond localhost.
import base64, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

def _jwt_none():
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return b({"alg": "none", "typ": "JWT"}) + "." + b({"sub": "1", "role": "admin"}) + "."

class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="text/html", extra=None, cookies=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        o = self.headers.get("Origin")
        if o:
            self.send_header("Access-Control-Allow-Origin", o)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        for c in cookies: self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def do_OPTIONS(self): self._send(200, extra={"Allow": "GET,POST,PUT,DELETE,TRACE,OPTIONS"})
    do_HEAD = lambda self: self._send(200)
    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        if u.path == "/graphql" and b"__schema" in body:
            self._send(200, b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}', "application/json")
        else:
            self._send(404, b"nf")
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/":
            page = (b'<a href="/search?q=a">s</a><a href="/item?id=1">i</a><a href="/go?next=/">g</a>'
                    b'<a href="/download?file=report.txt">d</a><a href="/fetch?url=http://example.org/x">f</a>'
                    b'<a href="/account">acct</a><a href="/private">priv</a>'
                    b'<script src="/static/main.js"></script>')
            self._send(200, page, cookies=["sid=demo123", "token=" + _jwt_none()])
        elif u.path == "/.env": self._send(200, b"DB_PASSWORD=demo-not-real\nAPP_ENV=lab\n", "text/plain")
        elif u.path == "/search": self._send(200, ("<p>results for %s</p>" % q.get("q", [""])[0]).encode())
        elif u.path == "/go" or u.path == "/hop":
            self.send_response(302)
            self.send_header("Location", q.get("next", q.get("to", ["/"]))[0]); self.end_headers()
        elif u.path == "/item":
            v = q.get("id", [""])[0]
            self._send(500 if "'" in v else 200, b"You have an error in your SQL syntax near ''" if "'" in v else b"item")
        elif u.path == "/download":
            v = q.get("file", [""])[0]
            if ".." in v and "etc/passwd" in v.replace("\\", "/"):
                self._send(200, b"root:x:0:0:root:/root:/bin/bash\n", "text/plain")  # simulated
            else:
                self._send(200, ("file: %s" % v).encode())
        elif u.path == "/fetch": self._send(200, b"fetched")
        elif u.path == "/graphiql": self._send(200, b"<title>GraphiQL</title>")
        elif u.path == "/robots.txt": self._send(200, b"User-agent: *\nDisallow: /admin\nDisallow: /backup\nDisallow: /static\n", "text/plain")
        elif u.path == "/account": self._send(200, b"<h1>Your account</h1><p>profile, orders, billing</p>")  # BROKEN: no auth check
        elif u.path == "/private":
            if "session=lab-session" in (self.headers.get("Cookie") or ""):
                self._send(200, b"<h1>Private area</h1>")
            else:
                self._send(401, b"login required")
        elif u.path == "/static/main.js": self._send(200, b'var k="AKIAIOSFODNN7EXAMPLE";', "application/javascript")
        else: self._send(404, b"nf")

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), H).serve_forever()
