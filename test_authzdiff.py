"""End-to-end check against a local fake API with one IDOR, one safe and one public endpoint."""
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import authzdiff

DOC = {"id": 1, "owner": "alice@example.com", "title": "A'nin gizli belgesi"}


class FakeAPI(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status, body="", location=None):
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.headers.get("If-None-Match"):  # browser cache header copied from the HAR
            return self._reply(304)
        user = {"session=a": "a", "session=b": "b"}.get(self.headers.get("Cookie"))
        if self.path == "/api/public":
            return self._reply(200, '{"version": "1.0"}')
        if user is None:
            return self._reply(302, location="/login")
        if self.path == "/api/docs/1":  # IDOR: any logged-in user reads A's doc
            return self._reply(200, json.dumps(DOC))
        if self.path == "/api/docs/2":  # correct owner check
            return self._reply(200, '{"id": 2}') if user == "a" else self._reply(403, "forbidden")
        self._reply(404)

    def do_POST(self):
        self._reply(500, "unsafe request must not be replayed")


def har(port):
    def entry(method, url):
        return {"request": {"method": method, "url": url, "headers": [
            {"name": ":authority", "value": "x"}, {"name": "Cookie", "value": "session=a"},
            {"name": "Accept-Encoding", "value": "gzip"}, {"name": "If-None-Match", "value": '"v1"'}]}}
    base = f"http://127.0.0.1:{port}"
    return {"log": {"entries": [
        entry("GET", f"{base}/api/docs/1"), entry("GET", f"{base}/api/docs/2"),
        entry("GET", f"{base}/api/public"), entry("GET", f"{base}/api/docs/1"),  # duplicate
        entry("POST", f"{base}/api/docs/1/delete"),  # unsafe, skipped by default
        entry("OPTIONS", f"{base}/api/docs/1"),  # CORS preflight: no body, would read as LIKELY
        entry("GET", "https://analytics.example.com/t"),  # out of scope
    ]}}


def test_end_to_end():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAPI)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tmp = tempfile.mkdtemp()
    har_path = os.path.join(tmp, "a.har")
    with open(har_path, "w", encoding="utf-8") as f:
        json.dump(har(server.server_port), f)
    config = {"identities": {"B": {"Cookie": "session=b"}, "anon": {}},
              "markers": ["alice@example.com"]}
    try:
        reqs = authzdiff.load_requests(har_path, "127.0.0.1")
        assert [urlpath(r["url"]) for r in reqs] == ["/api/docs/1", "/api/docs/2", "/api/public"]
        assert "Accept-Encoding" not in reqs[0]["headers"] and ":authority" not in reqs[0]["headers"]
        assert len(authzdiff.load_requests(har_path, "127.0.0.1", unsafe=True)) == 5

        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0)
        got = {(urlpath(r["url"]), n): res["verdict"] for r in rows for n, res in r["results"].items()}
        assert got == {
            ("/api/docs/1", "B"): "LEAK", ("/api/docs/1", "anon"): "BLOCKED",  # 302 to login
            ("/api/docs/2", "B"): "BLOCKED", ("/api/docs/2", "anon"): "BLOCKED",
            ("/api/public", "B"): "LIKELY", ("/api/public", "anon"): "LIKELY",
        }, got
        md = authzdiff.report(rows, ["B", "anon"])
        assert "**LEAK** `GET /api/docs/1` as B" in md and "sizan: alice@example.com" in md
    finally:
        server.shutdown()


def test_swap_identity_is_case_insensitive():
    out = authzdiff.swap_identity({"cookie": "session=a", "Authorization": "Bearer A", "X": "1"},
                                  ["Cookie", "Authorization"], {"Cookie": "session=b"})
    assert out == {"X": "1", "Cookie": "session=b"}


def test_report_warns_on_dead_baseline_and_escapes_pipes():
    rows = [{"method": "GET", "url": "http://h/a?x=1|2", "base_status": 302,
             "results": {"B": {"status": 302, "verdict": "BLOCKED", "similarity": 0.0, "leaked": []}}}]
    md = authzdiff.report(rows, ["B"])
    assert "1 istekte A'nin tabani 2xx degil" in md, md
    assert "x=1\\|2" in md, md


def urlpath(u):
    return authzdiff.urlsplit(u).path


if __name__ == "__main__":
    test_swap_identity_is_case_insensitive()
    test_report_warns_on_dead_baseline_and_escapes_pipes()
    test_end_to_end()
    print("OK")
