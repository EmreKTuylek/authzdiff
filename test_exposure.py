"""Public-directory markers are not leaks; credential fields shown to others are EXPOSED."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import authzdiff

USERS = [{"username": "alice", "email": "alice@example.com"},
         {"username": "bob", "email": "bob@example.com"}]


class API(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, status, obj):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode())

    def do_GET(self):
        user = {"s=a": 0, "s=b": 1}.get(self.headers.get("Cookie"))
        if self.path == "/users":  # public directory, by design
            return self._json(200, {"users": USERS})
        if self.path == "/users/_debug":  # everyone's password, to anyone: a real bug
            return self._json(200, {"users": [{**u, "password": f"pw-{u['username']}-123"}
                                              for u in USERS]})
        if user is None:
            return self._json(401, {"error": "login"})
        if self.path == "/me":
            return self._json(200, USERS[user])
        if self.path == "/notes/9001":  # IDOR: A's private note, readable by B
            return self._json(200, {"id": 9001, "owner": "alice@example.com", "text": "hi"})
        self._json(404, {})


def test_public_directory_is_not_a_leak_but_exposed_passwords_are():
    server = ThreadingHTTPServer(("127.0.0.1", 0), API)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    reqs = [{"method": "GET", "url": base + p, "headers": {"Cookie": "s=a"}, "body": None}
            for p in ("/me", "/users", "/users/_debug", "/notes/9001")]
    config = {"identities": {"B": {"Cookie": "s=b"}, "anon": {}}}
    try:
        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0)
        got = {(authzdiff.urlsplit(r["url"]).path, n): res["verdict"]
               for r in rows for n, res in r["results"].items()}
        assert got[("/users", "B")] == "PUBLIC" and got[("/users", "anon")] == "PUBLIC", got
        assert got[("/users/_debug", "B")] == "EXPOSED", got
        assert got[("/users/_debug", "anon")] == "EXPOSED", got
        assert rows[2]["results"]["anon"]["leaked"] == ["password"]  # key name, never the value
        assert got[("/notes/9001", "B")] in ("LIKELY", "LEAK"), got  # still found without markers
        md = authzdiff.report(rows, ["B", "anon"])
        assert "pw-alice-123" not in md
    finally:
        server.shutdown()


def test_sensitive_fields():
    a = '{"user": {"name": "alice", "password": "x1", "api_key": "k", "token_type": "bearer"}}'
    assert authzdiff.sensitive_fields(a, a) == ["api_key", "password"]
    b = '{"user": {"name": "bob", "password": "x2", "api_key": ""}}'
    assert authzdiff.sensitive_fields(a, b) == []  # B's own secret, not A's
    assert authzdiff.sensitive_fields("<html>", "<html>") == []
    masked = '{"cardNum": "************1111"}'
    assert authzdiff.sensitive_fields(masked, masked) == []
    flags = '{"password": false, "api_key": "[REDACTED]", "secret": 0}'
    assert authzdiff.sensitive_fields(flags, flags) == []
    i18n = '{"LABEL_PASSWORD": "Password", "FORGOT_PASSWORD": "Forgot your password?"}'
    assert authzdiff.sensitive_fields(i18n, i18n) == []  # translation file, seen on a real HAR
    diary = '{"secret": "alice secret for her diary"}'
    assert authzdiff.sensitive_fields(diary, diary, public=False) == ["secret"]  # behind login


def test_review_fixes():
    # learned markers never include secrets: they would be printed in the report
    body = '{"email": "alice@example.com", "access_token": "tok-abcdef-123", "password": "pw-alice-1"}'
    assert authzdiff.json_strings(body) == {"alice@example.com"}
    # REST bodies that look a bit like GraphQL: no crash, not dropped
    assert authzdiff.gql_request("POST", "http://t/api", '{"extensions": 101}', "application/json") is None
    assert authzdiff.gql_request("GET", "http://t/search?query=laptop42", None) is None
    # same operation name, different inline ID: two requests, not one
    k1 = authzdiff.gql_request("POST", "http://t/graphql", json.dumps({"operationName": "O", "query": "query O { order(id: 1) { id } }"}))
    k2 = authzdiff.gql_request("POST", "http://t/graphql", json.dumps({"operationName": "O", "query": "query O { order(id: 2) { id } }"}))
    assert k1["key"] != k2["key"]
    # a token variable is not an object ID (ids go to --json); authorId still is
    op = {"query": "query Q($t: String, $authorId: ID) { q }",
          "variables": {"token": "abc123def456ghi789", "authorId": "12345"}}
    assert authzdiff.gql_ids(op) == ["12345"]


def test_expired_warning_ignores_action_redirects():
    def row(status, redirect=None):
        res = {"status": 401, "verdict": "BLOCKED", "similarity": 0.0, "leaked": []}
        return {"method": "GET", "url": "http://t/x", "base_status": status, "results": {"B": res},
                **({"redirect": redirect} if redirect else {})}
    md = authzdiff.report([row(200), row(302, "/admin")], ["B"])
    assert "Warning" not in md  # 302 -> /admin is what the admin action answers
    md = authzdiff.report([row(302, "/login?next=/x"), row(401)], ["B"])
    assert "not 2xx on 2 request" in md


if __name__ == "__main__":
    test_sensitive_fields()
    test_review_fixes()
    test_expired_warning_ignores_action_redirects()
    test_public_directory_is_not_a_leak_but_exposed_passwords_are()
    print("OK")
