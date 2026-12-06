"""Peer HAR (measured SAME, ID swap) and structural JSON comparison, against a local fake API."""
import difflib
import json
import os
import re
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import authzdiff

USERS = {"session=a": ("a", "1"), "session=b": ("b", "2")}
ORDERS = {"101": {"id": 101, "owner": "1", "item": "Kahve makinesi", "total": 1450},
          "202": {"id": 202, "owner": "2", "item": "Bisiklet kaski", "total": 900}}
MY_ORDERS = {"a": [ORDERS["101"]], "b": [ORDERS["202"]]}
# Same template, different person: difflib calls these ~0.9 similar, they share no data.
ACCOUNTS = {"a": {"account_holder_full_name": "Ali", "account_home_city_name": "Ankara",
                  "account_membership_tier": 1, "account_loyalty_points": 120},
            "b": {"account_holder_full_name": "Bob", "account_home_city_name": "Bursa",
                  "account_membership_tier": 2, "account_loyalty_points": 340}}


class FakeAPI(BaseHTTPRequestHandler):
    hits = []

    def log_message(self, *args):
        pass

    def _reply(self, status, body=""):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode() if isinstance(body, str) else json.dumps(body).encode())

    def do_GET(self):
        FakeAPI.hits.append(self.path)
        m = re.fullmatch(r"/api/products/(\d+)", self.path)
        if m:  # public catalog
            return self._reply(200, {"product": int(m[1]), "name": f"Urun numarasi {m[1]}"})
        user, uid = USERS.get(self.headers.get("Cookie"), (None, None))
        if user is None:
            return self._reply(401, "login")
        if self.path == "/api/me/orders":  # (ii) session-scoped, safe
            return self._reply(200, MY_ORDERS[user])
        m = re.fullmatch(r"/api/orders/(\d+)", self.path)
        if m:  # (iii) IDOR: any logged-in user reads any order
            return self._reply(200, ORDERS[m[1]])
        m = re.fullmatch(r"/api/users/(\d+)/orders/(\d+)", self.path)
        if m:  # (iii) hidden IDOR: parent ID checked, child ID not
            return self._reply(200, ORDERS[m[2]]) if m[1] == uid else self._reply(403, "forbidden")
        if re.fullmatch(r"/api/accounts/\d+", self.path):  # (i) ignores the ID: caller's own
            return self._reply(200, ACCOUNTS[user])
        if self.path in ("/api/only-a", "/api/only-b/7"):
            return self._reply(200, {"ok": user})
        self._reply(404)


def har(port, cookie, paths):
    return {"log": {"entries": [
        {"request": {"method": "GET", "url": f"http://127.0.0.1:{port}{p}",
                     "headers": [{"name": "Cookie", "value": cookie}]}} for p in paths]}}


A_PATHS = ["/api/me/orders", "/api/orders/101", "/api/users/1/orders/101", "/api/accounts/1",
           "/api/products/5", "/api/only-a"]
B_PATHS = ["/api/logout", "/api/only-b/7", "/api/me/orders", "/api/orders/202",
           "/api/users/2/orders/202", "/api/accounts/2", "/api/products/7"]  # (iv) only-b, logout


def test_structural_similarity():
    a, b = json.dumps(ACCOUNTS["a"]), json.dumps(ACCOUNTS["b"])
    assert difflib.SequenceMatcher(None, a, b).ratio() >= 0.9  # the old comparator: "similar"
    sim, info = authzdiff.similarity(a, b)
    assert sim < 0.5 and info == {"comparator": "json", "keys": 1.0, "values": 0.0}, (sim, info)
    # same data, new timestamp: similar once the volatile key is known, close to it before
    t1 = json.dumps({**ACCOUNTS["a"], "server_time": "2026-12-07T10:00:00"})
    t2 = json.dumps({**ACCOUNTS["a"], "server_time": "2026-12-07T10:00:05"})
    assert authzdiff.volatile_keys(t1, t2) == {"server_time"}
    assert authzdiff.similarity(t1, t2, {"server_time"})[0] == 1.0
    assert authzdiff.similarity(t1, t2)[0] == 0.8
    assert authzdiff.similarity('{"n": 1}', '{"n": true}')[0] == 0.0
    assert authzdiff.similarity("<p>x</p>", "<p>x</p>") == (1.0, {"comparator": "text"})
    assert authzdiff.similarity('{"items": []}', '{"items": []}')[0] == 1.0


def test_route_pairing_and_swap_urls():
    rk = authzdiff.route_key
    assert rk("GET", "http://h/api/users/1/orders/101") == rk("GET", "http://h/api/users/2/orders/202")
    assert rk("GET", "http://h/a?id=5&q=x") == rk("GET", "http://h/a?q=x&id=9")
    assert rk("GET", "http://h/a?q=x") != rk("GET", "http://h/a?q=y")
    assert rk("GET", "http://h/api/me") != rk("POST", "http://h/api/me")
    ids = authzdiff.id_values("http://h/api/users/1/orders/101?ref=ord_77&q=x")
    assert ids == {3: "1", 5: "101", "?ref": "ord_77"}, ids
    assert authzdiff.with_ids("http://h/api/users/2/orders/202?ref=ord_9&q=x", {5: "101"}) == \
        "http://h/api/users/2/orders/101?ref=ord_9&q=x"
    assert authzdiff.with_ids("http://h/a?ref=ord_9", {"?ref": "ord_77"}) == "http://h/a?ref=ord_77"


def test_peer_end_to_end():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAPI)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port, tmp = server.server_port, tempfile.mkdtemp()
    a_har, b_har = os.path.join(tmp, "a.har"), os.path.join(tmp, "b.har")
    for path, cookie, paths in ((a_har, "session=a", A_PATHS), (b_har, "session=b", B_PATHS)):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(har(port, cookie, paths), f)
    config = {"identities": {"B": {"Cookie": "session=b"}, "anon": {}}}
    try:
        reqs = authzdiff.load_requests(a_har, "127.0.0.1")
        peer = authzdiff.load_requests(b_har, "127.0.0.1")
        FakeAPI.hits.clear()
        plain = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0)
        plain_sent = len(FakeAPI.hits)
        FakeAPI.hits.clear()
        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0, peers={"B": peer})
        main = {urlpath(r["url"]): r["results"]["B"] for r in rows if "via" not in r}
        swaps = {(urlpath(r["url"]), *r["results"]): r for r in rows if r.get("via") == "swap"}

        # (i) session-scoped route that ignores the ID: no longer a false LIKELY
        assert plain[3]["results"]["B"]["verdict"] == "CHECK", plain[3]  # structural, no peer
        assert plain[3]["results"]["B"]["compare"]["values"] == 0.0
        assert main["/api/accounts/1"]["verdict"] == "SAME", main["/api/accounts/1"]
        assert main["/api/accounts/1"]["basis"] == "peer"
        # (ii) /api/me/orders: measured SAME, B's control is its own replay so no extra request
        assert main["/api/me/orders"]["verdict"] == "SAME" and main["/api/me/orders"]["basis"] == "peer"
        assert main["/api/me/orders"]["own_similarity"] == 1.0
        # (iii) plain IDOR is still a finding; the hidden one only shows up through the swap
        assert main["/api/orders/101"]["verdict"] == "LEAK"  # A's item learned from /me/orders
        assert main["/api/users/1/orders/101"]["verdict"] == "BLOCKED"
        hidden = swaps[("/api/users/2/orders/101", "B")]["results"]["B"]
        assert hidden["verdict"] == "LEAK" and hidden["leaked"] == ["Kahve makinesi"], hidden
        assert swaps[("/api/users/1/orders/202", "B")]["results"]["B"]["verdict"] == "BLOCKED"
        assert swaps[("/api/users/2/orders/202", "A")]["results"]["A"]["verdict"] == "BLOCKED"
        assert swaps[("/api/orders/202", "A")]["results"]["A"]["verdict"] == "LIKELY"  # reverse
        assert swaps[("/api/accounts/2", "A")]["results"]["A"]["verdict"] == "SAME"
        assert swaps[("/api/products/7", "A")]["results"]["A"]["verdict"] == "PUBLIC"
        # (iv) routes only one side visited: no pair, no swap, never sent
        assert "/api/only-b/7" not in FakeAPI.hits and "/api/logout" not in FakeAPI.hits
        assert not any(r["of"].endswith("/api/only-a") for r in rows if r.get("via"))
        assert len(swaps) == 6, sorted(swaps)
        # extra requests: 4 controls (me/orders reused) + 6 swaps (3 reverse, 1 reverse + 2 single-ID
        # swaps on the nested route); the products row pairs too because its IDs differ
        assert len(FakeAPI.hits) - plain_sent == 10, FakeAPI.hits

        md = authzdiff.report(rows, ["B", "anon"])
        assert "## ID swap (peer HAR)" in md and "SAME* 200" in md
        assert "as B [swap, A's object]" in md, md

        cfg = os.path.join(tmp, "c.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump(config, f)
        out, js = os.path.join(tmp, "r.md"), os.path.join(tmp, "r.json")
        assert authzdiff.main([a_har, "-c", cfg, "-s", "127.0.0.1", "--delay", "0", "-o", out,
                               "--json", js, "--peer", f"B={b_har}"]) == 1
        with open(js, encoding="utf-8") as f:
            data = json.load(f)
        assert sum(r.get("via") == "swap" for r in data) == 6
        try:
            authzdiff.main([a_har, "-c", cfg, "-s", "127.0.0.1", "--peer", f"anon={b_har}"])
            raise AssertionError("anon has no credentials, must be refused")
        except SystemExit:
            pass
    finally:
        server.shutdown()


def urlpath(u):
    return authzdiff.urlsplit(u).path


if __name__ == "__main__":
    test_structural_similarity()
    test_route_pairing_and_swap_urls()
    test_peer_end_to_end()
    print("OK")
