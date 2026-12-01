"""Scope-safety regression tests. Self-contained: spins up two throwaway local
servers on 127.0.0.1 (in scope) and 127.0.0.2 (out of scope) on ephemeral ports.

    python3 -m unittest discover -s tests -v
"""
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nexascan as n  # noqa: E402

SINK_HITS = []


class _Sink(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        SINK_HITS.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def _make_app(sink_port):
    class App(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/hop-out"):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.2:{sink_port}/leak")
                self.end_headers()
            elif self.path.startswith("/hop-in"):
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
            else:
                body = b"final:" + (self.headers.get("Cookie") or "none").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
    return App


class ScopeSafety(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.sink = HTTPServer(("127.0.0.2", 0), _Sink)
        except OSError:
            raise unittest.SkipTest("127.0.0.2 not available on this OS")
        cls.sink_port = cls.sink.server_address[1]
        cls.app = HTTPServer(("127.0.0.1", 0), _make_app(cls.sink_port))
        cls.app_port = cls.app.server_address[1]
        for s in (cls.sink, cls.app):
            threading.Thread(target=s.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.sink.shutdown()
        cls.app.shutdown()

    def setUp(self):
        SINK_HITS.clear()
        n.CFG.scope = n.Scope(["127.0.0.1"])
        n.CFG.auth_headers = {"Cookie": "session=SECRET", "Authorization": "Bearer SECRET"}
        n.CFG.rate = 0.0
        n.CFG.blocked = 0

    def tearDown(self):
        n.CFG.scope, n.CFG.auth_headers, n.CFG.rate = None, {}, 0.0

    def test_out_of_scope_redirect_is_not_followed(self):
        st, _, _ = n.http_get(f"http://127.0.0.1:{self.app_port}/hop-out")
        self.assertEqual(st, 302)
        self.assertEqual(SINK_HITS, [])
        self.assertEqual(n.CFG.blocked, 1)

    def test_in_scope_redirect_is_followed_with_auth(self):
        st, _, body = n.http_get(f"http://127.0.0.1:{self.app_port}/hop-in")
        self.assertEqual(st, 200)
        self.assertIn("session=SECRET", body)

    def test_direct_out_of_scope_request_raises(self):
        with self.assertRaises(n.OutOfScope):
            n.http_get(f"http://127.0.0.2:{self.sink_port}/direct")
        self.assertEqual(SINK_HITS, [])

    def test_passive_requests_never_carry_credentials(self):
        n.http_get(f"http://127.0.0.2:{self.sink_port}/passive", passive=True)
        self.assertEqual(SINK_HITS, [("/passive", None, None)])

    def test_non_http_schemes_are_refused(self):
        st, _, _ = n.http_get("file:///etc/passwd")
        self.assertIsNone(st)

    def test_rate_limit_is_global(self):
        n.CFG.rate = 20.0
        t0 = time.time()
        threads = [threading.Thread(target=n.http_get,
                                    args=(f"http://127.0.0.1:{self.app_port}/",))
                   for _ in range(21)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertGreaterEqual(time.time() - t0, 0.9)


if __name__ == "__main__":
    unittest.main()
