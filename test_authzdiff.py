"""End-to-end check against a local fake API with one IDOR, one safe and one public endpoint."""
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import authzdiff

DOC = {"id": 1, "owner": "alice@example.com", "title": "A'nin gizli belgesi"}


class FakeAPI(BaseHTTPRequestHandler):
    calls = 0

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
        if self.path == "/api/me":  # session-scoped profile with a per-call nonce
            FakeAPI.calls += 1
            email = "alice@example.com" if user == "a" else "bob@example.com"
            return self._reply(200, json.dumps({"email": email, "nonce": f"n-{FakeAPI.calls:06d}"}))
        if self.path == "/api/me/cart":  # session-scoped: each user gets their own (empty) cart
            return self._reply(200, '{"items": []}')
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
        entry("GET", f"{base}/api/me/cart"),
        entry("GET", f"{base}/static/app.js?v=3"),  # static asset: noise, skipped
        {**entry("GET", f"{base}/fonts/x"), "_resourceType": "font"},  # Chrome HAR type field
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
        assert [urlpath(r["url"]) for r in reqs] == ["/api/docs/1", "/api/docs/2", "/api/public",
                                                     "/api/me/cart"]
        assert "Accept-Encoding" not in reqs[0]["headers"] and ":authority" not in reqs[0]["headers"]
        # --unsafe: POST .../delete still skipped by the dangerous-path filter, OPTIONS never sent
        assert len(authzdiff.load_requests(har_path, "127.0.0.1", unsafe=True)) == 4
        assert len(authzdiff.load_requests(har_path, "127.0.0.1", unsafe=True, exclude="")) == 5

        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0)
        got = {(urlpath(r["url"]), n): res["verdict"] for r in rows for n, res in r["results"].items()}
        assert got == {
            ("/api/docs/1", "B"): "LEAK", ("/api/docs/1", "anon"): "BLOCKED",  # 302 to login
            ("/api/docs/2", "B"): "BLOCKED", ("/api/docs/2", "anon"): "BLOCKED",
            ("/api/public", "B"): "PUBLIC", ("/api/public", "anon"): "PUBLIC",  # anon reads it too
            ("/api/me/cart", "B"): "SAME", ("/api/me/cart", "anon"): "BLOCKED",  # no ID in URL
        }, got
        md = authzdiff.report(rows, ["B", "anon"])
        assert "**LEAK** `GET /api/docs/1` as B" in md and "leaked: alice@example.com" in md

        # the CLI end to end: files in, report out, exit code 1 on findings
        cfg_path, out = os.path.join(tmp, "config.json"), os.path.join(tmp, "r.md")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(config, f)
        js = os.path.join(tmp, "r.json")
        code = authzdiff.main([har_path, "-c", cfg_path, "-s", "127.0.0.1", "--delay", "0",
                               "-o", out, "--json", js])
        assert code == 1
        with open(js, encoding="utf-8") as f:
            assert json.load(f)[0]["results"]["B"]["verdict"] == "LEAK"
        with open(out, encoding="utf-8") as f:
            assert "## Findings" in f.read()
    finally:
        server.shutdown()


def test_learned_markers():
    """No markers in the config: A's email is learned from /api/me and turns the IDOR into LEAK."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAPI)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    reqs = [{"method": "GET", "url": base + p, "headers": {"Cookie": "session=a"}, "body": None}
            for p in ("/api/me", "/api/docs/1")]
    config = {"identities": {"B": {"Cookie": "session=b"}, "anon": {}}}
    try:
        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0)
        me, doc = rows[0]["results"]["B"], rows[1]["results"]["B"]
        assert me["verdict"] in ("SAME", "CHECK"), me  # B sees its own profile, never a finding
        assert doc["verdict"] == "LEAK" and doc["leaked"] == ["alice@example.com"], doc
        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0, learn=False)
        assert rows[1]["results"]["B"]["verdict"] == "LIKELY"
    finally:
        server.shutdown()


def test_learn_markers_skips_nonces_and_shared_values():
    a1 = '{"email": "alice@example.com", "nonce": "n-000001", "plan": "premium"}'
    a2 = '{"email": "alice@example.com", "nonce": "n-000002", "plan": "premium"}'
    b = '{"email": "bob@example.com", "nonce": "n-000003", "plan": "premium"}'
    assert authzdiff.learn_markers((200, a1), (200, a2), [(200, b)]) == {"alice@example.com"}
    assert authzdiff.json_strings("<html>not json</html>") == set()


def test_load_requests_real_browser_har():
    """Gemini review: subdomain/scheme scope, logout, HTTP/2 split cookies, cache hits."""
    def e(url, headers=(("Cookie", "session=a"),), **extra):
        return {"request": {"method": "GET", "url": url,
                            "headers": [{"name": n, "value": v} for n, v in headers]}, **extra}
    entries = [
        e("https://app.t.com/api/x/1"),
        e("https://support.t.com/api/y"),                      # subdomain: out unless asked
        e("ftp://app.t.com/z"),                                # not http(s)
        e("https://APP.T.COM/api/logout"),                     # kills sessions
        e("https://app.t.com/api/x/2", headers=(("cookie", "session=a"), ("cookie", "_ga=1"))),
        e("https://app.t.com/api/x/3", headers=(), _fromCache="memory"),
        e("https://app.t.com/api/x/3"),                        # the real one after the cache hit
    ]
    tmp = tempfile.mkdtemp()
    har_path = os.path.join(tmp, "b.har")
    with open(har_path, "w", encoding="utf-8") as f:
        json.dump({"log": {"entries": entries}}, f)
    reqs = authzdiff.load_requests(har_path, "App.T.com")
    assert [urlpath(r["url"]) for r in reqs] == ["/api/x/1", "/api/x/2", "/api/x/3"], reqs
    assert reqs[1]["headers"] == {"cookie": "session=a; _ga=1"}
    assert reqs[2]["headers"] == {"Cookie": "session=a"}
    assert len(authzdiff.load_requests(har_path, "t.com", subdomains=True)) == 4


def test_judge_edge_cases():
    m = ["alice@example.com"]
    # A's session died (401) but B still reads A's email: LEAK, not CHECK
    assert authzdiff.judge((401, "no"), (200, '{"e":"alice@example.com"}'), m, 0.9)[0] == "LEAK"
    # both redirected to the same presigned URL: not BLOCKED
    loc = "<redirect https://s3.example.com/alice.pdf?X-Amz-Signature=abc>"
    assert authzdiff.judge((302, loc), (302, loc), [], 0.9)[0] == "LIKELY"
    assert authzdiff.judge((200, "x"), (302, "<redirect /login>"), [], 0.9)[0] == "BLOCKED"


def test_refine_anon_and_bfla():
    ids = {"B": {"Cookie": "b"}, "anon": {}}
    def row(url, b, anon):
        return {"url": url, "results": {"B": {"verdict": b}, "anon": {"verdict": anon}}}
    r = row("http://h/api/invoices/1042", "LIKELY", "LIKELY")  # IDOR with no auth at all
    authzdiff.refine(r, ids)
    assert (r["results"]["anon"]["verdict"], r["results"]["B"]["verdict"]) == ("ANON", "PUBLIC")
    r = row("http://h/api/admin/settings", "LIKELY", "BLOCKED")
    authzdiff.refine(r, ids, same=False)
    assert r["results"]["B"]["verdict"] == "LIKELY"  # BFLA run keeps it


def test_mask_url_and_send_errors():
    assert authzdiff.mask_url("http://h/a?id=5&access_token=s3cr3t&X-Amz-Signature=x") == \
        "http://h/a?id=5&access_token=***&X-Amz-Signature=***"
    status, _ = authzdiff.send(authzdiff.make_opener(), "GET", "http://127.0.0.1:9/x",
                               {"Referer": "https://t.com/çay"}, None, timeout=2)
    assert status == 0  # non-latin-1 header: no crash


def test_swap_identity_is_case_insensitive():
    out = authzdiff.swap_identity({"cookie": "session=a", "Authorization": "Bearer A", "X": "1"},
                                  ["Cookie", "Authorization"], {"Cookie": "session=b"})
    assert out == {"X": "1", "Cookie": "session=b"}


def test_report_warns_on_dead_baseline_and_escapes_pipes():
    rows = [{"method": "GET", "url": "http://h/a?x=1|2", "base_status": 302,
             "results": {"B": {"status": 302, "verdict": "BLOCKED", "similarity": 0.0, "leaked": []}}}]
    md = authzdiff.report(rows, ["B"])
    assert "not 2xx on 1 request(s)" in md, md
    assert "x=1\\|2" in md, md


def test_has_object_id():
    yes = ["/rest/basket/6", "/api/Users/26?x=1", "/doc?id=42",
           "/files/3f2a9c1e-8b7d-4e6f-9a01-1234567890ab", "/s/aB3dE5fG7hJ9",
           "/api/users/26.json", "/invoices/1042.pdf", "/orders/ord_42", "/node/org:123",
           "/q?id=VXNlcjoxMg%3D%3D"]
    no = ["/rest/user/whoami", "/api/v2/orders", "/rest/deluxe-membership", "/search?q=shoes"]
    for p in yes:
        assert authzdiff.has_object_id("http://h" + p), p
    for p in no:
        assert not authzdiff.has_object_id("http://h" + p), p


def urlpath(u):
    return authzdiff.urlsplit(u).path


if __name__ == "__main__":
    test_swap_identity_is_case_insensitive()
    test_has_object_id()
    test_load_requests_real_browser_har()
    test_judge_edge_cases()
    test_refine_anon_and_bfla()
    test_mask_url_and_send_errors()
    test_report_warns_on_dead_baseline_and_escapes_pipes()
    test_learn_markers_skips_nonces_and_shared_values()
    test_learned_markers()
    test_end_to_end()
    print("OK")
