"""Method swap: a POST blocked for B is retried once as GET with the body in the query string.
Fake app modelled on PortSwigger's "Method-based access control can be circumvented" lab."""
import json
import os
import re
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import authzdiff

USERS = {"session=admin": "administrator", "session=wiener": "wiener"}


class FakeApp(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _go(self, status, location=None):
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.end_headers()

    def _roles(self, params, admin_only):
        user = USERS.get(self.headers.get("Cookie"))
        if user is None:
            return self._go(302, "/login")
        if admin_only and user != "administrator":
            return self._go(401)
        if params.get("username") and params.get("action"):
            return self._go(302, "/admin")
        self._go(400)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        params = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        self._roles(params, admin_only=True)  # both endpoints check the role on POST

    def do_GET(self):
        u = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/settings":  # GET renders the form page: not the action
            self.send_response(200)
            self.end_headers()
            return self.wfile.write(b"<form method=post>settings</form>")
        # /admin-roles forgets the role check on GET (the bug), /secure-roles does not
        self._roles(params, admin_only=u.path != "/admin-roles")


def test_as_get():
    form = "application/x-www-form-urlencoded"
    assert authzdiff.as_get("http://t/r", "username=carlos&action=upgrade", form) == \
        "http://t/r?username=carlos&action=upgrade"
    assert authzdiff.as_get("http://t/r?x=1", '{"a": "b", "n": 2}', "application/json") == \
        "http://t/r?x=1&a=b&n=2"
    assert authzdiff.as_get("http://t/r", '{"a": {"nested": 1}}', "application/json") is None
    assert authzdiff.as_get("http://t/r", "<xml/>", "text/xml") is None
    assert authzdiff.as_get("http://t/r", None, form) is None
    # A's login POST must never be replayed with B's cookie (it can turn B's session into A's)
    danger = re.compile(authzdiff.DANGEROUS, re.I)
    assert danger.search("/login?") and danger.search("/api/sign-in?")
    assert not danger.search("/api/loginHistory?") and not danger.search("/admin-roles?")


def test_method_swap_end_to_end():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        def post(path):
            return {"request": {
                "method": "POST", "url": f"http://127.0.0.1:{port}{path}",
                "headers": [{"name": "Cookie", "value": "session=admin"},
                            {"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                "postData": {"mimeType": "application/x-www-form-urlencoded",
                             "text": "username=carlos&action=upgrade"}}}
        tmp = tempfile.mkdtemp()
        with open(os.path.join(tmp, "a.har"), "w") as f:
            json.dump({"log": {"entries": [post("/admin-roles"), post("/secure-roles"),
                                           post("/settings")]}}, f)
        reqs = authzdiff.load_requests(os.path.join(tmp, "a.har"), "127.0.0.1", unsafe=True)
        config = {"identities": {"wiener": {"Cookie": "session=wiener"}, "anon": {}}}
        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0, same=False)
        got = {(urlsplit(r["url"]).path, n): (res["verdict"], res.get("method"))
               for r in rows for n, res in r["results"].items()}
        assert got[("/admin-roles", "wiener")] == ("LIKELY", "GET"), got  # found via GET
        assert got[("/admin-roles", "anon")] == ("BLOCKED", None), got  # GET -> /login: no match
        assert got[("/secure-roles", "wiener")] == ("BLOCKED", None), got  # GET checked too
        assert got[("/settings", "wiener")] == ("BLOCKED", None), got  # a form page is no bypass
        md = authzdiff.report(rows, ["wiener", "anon"])
        assert "as GET" in md, md
    finally:
        server.shutdown()


if __name__ == "__main__":
    test_as_get()
    test_method_swap_end_to_end()
    print("OK")
