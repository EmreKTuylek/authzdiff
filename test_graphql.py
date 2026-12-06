"""GraphQL replay and SARIF output, end to end against a local fake GraphQL endpoint."""
import contextlib
import io
import json
import os
import re
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

import authzdiff

USERS = {"1": {"id": "1", "email": "alice@example.com", "name": "Alice"},
         "2": {"id": "2", "email": "bob@example.com", "name": "Bob"}}
DENIED = {"errors": [{"message": "not authorized"}]}


class FakeGQL(BaseHTTPRequestHandler):
    forbidden = []  # bodies that must never reach the server

    def log_message(self, *args):
        pass

    def _reply(self, status, doc):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(doc).encode())

    def _resolve(self, op, user):
        name = op.get("operationName")
        if name == "getUser":  # IDOR: any logged-in caller reads anyone's user
            return {"data": {"user": USERS[op["variables"]["id"]]}} if user else \
                {**DENIED, "data": None}
        if name == "getSecret":  # owner check, refused GraphQL-style: 200 + errors
            wanted = re.search(r'secret\(id:\s*"(\w+)"\)', op["query"])[1]
            return {"data": {"secret": {"note": "alice-private-note"}}} if user == wanted else \
                {**DENIED, "data": {"secret": None}}
        if name == "cart":  # session-scoped, same for everyone logged in
            return {"data": {"cart": {"items": []}}} if user else {**DENIED, "data": None}
        return {"errors": [{"message": "unknown operation"}]}

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if any(w in body for w in ("mutation", "__schema", "persistedQuery")):
            FakeGQL.forbidden.append(body)
            return self._reply(500, {"errors": [{"message": "must never be replayed"}]})
        user = {"session=a": "1", "session=b": "2"}.get(self.headers.get("Cookie"))
        req = json.loads(body)
        if isinstance(req, list):
            return self._reply(200, [self._resolve(op, user) for op in req])
        self._reply(200, self._resolve(req, user))


def post(url, payload, ctype="application/json"):
    return {"request": {"method": "POST", "url": url, "headers": [
        {"name": "Cookie", "value": "session=a"}, {"name": "Content-Type", "value": ctype}],
        "postData": {"mimeType": ctype,
                     "text": payload if isinstance(payload, str) else json.dumps(payload)}}}


GET_USER = "query getUser($id: ID!) { user(id: $id) { id email name } }"


def har(base):
    url = base + "/graphql"
    return {"log": {"entries": [
        post(url, {"operationName": "getUser", "query": GET_USER, "variables": {"id": "1"}}),
        post(url, {"operationName": "getUser", "query": GET_USER + "\n", "variables": {"id": "1"}}),
        post(url, {"operationName": "getSecret",
                   "query": 'query getSecret { secret(id: "1") { note } }'}),
        post(url, {"operationName": "cart", "query": "query cart { cart { items } }"}),
        # (iii) a mutation, plain and hidden behind a comment/string trick
        post(url, {"operationName": "setEmail",
                   "query": 'mutation setEmail { setEmail(v: "x") { id } }'}),
        post(url, {"query": '# query\n mutation { deleteUser(id: "1") }'}),
        # a document with a query and a mutation: operationName picks the mutation
        post(url, {"operationName": "wipe",
                   "query": "query cart { cart { items } } mutation wipe { wipe }"}),
        # (iv) batch with a mutation in it: skipped whole
        post(url, [{"operationName": "getUser", "query": GET_USER, "variables": {"id": "2"}},
                   {"operationName": "rm", "query": "mutation rm { rm }"}]),
        # (v) introspection and a persisted query (hash only)
        post(url, {"operationName": "IntrospectionQuery",
                   "query": "query IntrospectionQuery { __schema { types { name } } }"}),
        post(url, {"operationName": "getUser", "variables": {"id": "1"},
                   "extensions": {"persistedQuery": {"version": 1, "sha256Hash": "ab" * 32}}}),
    ]}}


def start():
    FakeGQL.forbidden = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGQL)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tmp = tempfile.mkdtemp()
    har_path = os.path.join(tmp, "a.har")
    with open(har_path, "w", encoding="utf-8") as f:
        json.dump(har(f"http://127.0.0.1:{server.server_port}"), f)
    return server, tmp, har_path


def test_graphql_end_to_end():
    server, tmp, har_path = start()
    config = {"identities": {"B": {"Cookie": "session=b"}, "anon": {}},
              "markers": ["alice@example.com"]}
    try:
        skipped = {}
        # --unsafe too: mutations are never sent, whatever the flags
        reqs = authzdiff.load_requests(har_path, "127.0.0.1", unsafe=True, skipped=skipped)
        assert [r["graphql"]["label"] for r in reqs] == \
            ["query getUser", "query getSecret", "query cart"], reqs  # duplicate getUser deduped
        assert skipped == {"mutation": 4, "introspection": 1,
                           "persisted query (hash only, cannot tell if read-only)": 1}, skipped
        assert reqs[0]["graphql"]["ids"] == ["1"] and reqs[1]["graphql"]["ids"] == ["1"]
        assert reqs[2]["graphql"]["ids"] == []
        assert authzdiff.load_requests(har_path, "127.0.0.1", graphql=False) == []  # POST: off

        rows = authzdiff.run(reqs, config, authzdiff.make_opener(), delay=0)
        got = {(r["graphql"]["label"], n): res["verdict"]
               for r in rows for n, res in r["results"].items()}
        assert got == {
            ("query getUser", "B"): "LEAK", ("query getUser", "anon"): "BLOCKED",     # (i)
            ("query getSecret", "B"): "BLOCKED", ("query getSecret", "anon"): "BLOCKED",  # (ii)
            ("query cart", "B"): "SAME", ("query cart", "anon"): "BLOCKED",
        }, got
        assert rows[1]["results"]["B"]["status"] == 200
        assert rows[1]["results"]["B"]["reason"] == "GraphQL errors, no data"
        md = authzdiff.report(rows, ["B", "anon"])
        assert "**LEAK** `POST /graphql (query getUser)` as B" in md, md
        assert "BLOCKED 200 (GraphQL errors, no data)" in md, md

        # without markers the IDOR still shows: the ID in `variables` makes it LIKELY, not SAME
        rows = authzdiff.run(reqs, {"identities": config["identities"]},
                             authzdiff.make_opener(), delay=0, learn=False)
        assert rows[0]["results"]["B"]["verdict"] == "LIKELY", rows[0]
        assert FakeGQL.forbidden == [], FakeGQL.forbidden  # (iii)-(v): nothing unsafe arrived
    finally:
        server.shutdown()


def test_cli_sarif_and_skip_note():
    server, tmp, har_path = start()
    cfg, out, sar = (os.path.join(tmp, n) for n in ("c.json", "r.md", "r.sarif"))
    with open(cfg, "w", encoding="utf-8") as f:
        json.dump({"identities": {"B": {"Cookie": "session=b"}, "anon": {}},
                   "markers": ["alice@example.com"]}, f)
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            code = authzdiff.main([har_path, "-c", cfg, "-s", "127.0.0.1", "--delay", "0",
                                   "-o", out, "--sarif", sar])
    finally:
        server.shutdown()
    assert code == 1
    assert "1 persisted query" in err.getvalue() and "4 mutation" in err.getvalue(), err.getvalue()
    assert FakeGQL.forbidden == []
    with open(sar, encoding="utf-8") as f:
        log = json.load(f)
    # required SARIF 2.1.0 fields: version, runs[].tool.driver.name, results[].message.text
    assert log["version"] == "2.1.0" and "sarif-2.1.0" in log["$schema"]
    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "AuthzDiff"
    rules = [r["id"] for r in driver["rules"]]
    assert rules == ["LEAK", "ANON", "LIKELY"]
    assert run["results"], run
    for res in run["results"]:
        assert rules[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] == ("error" if res["ruleId"] == "LEAK" else "warning")
        assert res["message"]["text"]
        loc = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert loc.endswith("/graphql"), loc
    assert [r["ruleId"] for r in run["results"]] == ["LEAK"]
    assert "POST /graphql (query getUser) as B" in run["results"][0]["message"]["text"]


def test_sarif_masks_secrets():
    rows = [{"method": "GET", "url": "http://h/api/docs/1?access_token=s3cr3t", "base_status": 200,
             "results": {"anon": {"status": 200, "verdict": "ANON", "similarity": 1.0,
                                  "leaked": []}}}]
    log = json.dumps(authzdiff.sarif(rows))
    assert "s3cr3t" not in log and "access_token=***" in log


def test_gql_op_parser():
    op = authzdiff.gql_op
    assert op('# mutation x\nquery Q { a(s: "mutation {") }') == ("query", "Q")
    assert op('query Q { a(s: """ } mutation { """) }') == ("query", "Q")
    assert op("fragment F on U { id } query Q { ...F }") == ("query", "Q")
    assert op("{ me { id } }") == ("query", None)
    assert op('query Q($id: ID = "x", $f: In = {a: 1}) @live { a }') == ("query", "Q")
    assert op("subscription S { a }") == ("subscription", "S")
    assert op("query A { a } mutation B { b }", "B") == ("mutation", "B")
    assert op("query A { a } mutation B { b }", "A") == ("query", "A")
    assert op("query A { a } mutation B { b }") is None   # ambiguous: skipped
    assert op("query A { a }", "Nope") is None
    assert op("Mutation { a }") == ("Mutation", None)     # not a keyword: not "query", skipped


def test_gql_request_forms():
    req = authzdiff.gql_request
    url = "http://h/graphql?query="
    assert req("GET", url + quote('mutation { rm(id: 1) }'), None) == {"skip": "mutation"}
    got = req("GET", url + quote('{ user(id: 42) { name } }'), None)
    assert got["label"] == "query" and got["ids"] == ["42"]
    assert req("GET", "http://h/api/users/1", None) is None
    got = req("POST", "http://h/gql", "{ order(id: \"ord_42\") { total } }", "application/graphql")
    assert got["ids"] == ["ord_42"]
    assert req("POST", "http://h/gql", "mutation { x }", "application/graphql") == \
        {"skip": "mutation"}
    assert req("POST", "http://h/api", '{"name": "x"}') is None  # plain JSON POST: not GraphQL
    assert req("POST", "http://h/g", json.dumps({"query": "{ __type(name: \"U\") { name } }"})) \
        == {"skip": "introspection"}
    assert req("POST", "http://h/g", json.dumps({"query": "{ a { __typename } }"}))["label"]
    # pagination numbers are not object IDs; string variables passed as JSON text are read
    assert authzdiff.gql_ids({"query": "{ posts(first: 10, after: 20) { id } }"}) == ["20"]
    got = authzdiff.gql_ids({"query": "{ a }", "variables": '{"input": {"orderId": 77}}'})
    assert got == ["77"], got
    assert authzdiff.gql_ids({"query": "{ a }", "variables": {"page": 3, "flag": True}}) == []


def test_gql_denied():
    d = authzdiff.gql_denied
    assert d('{"errors": [{"message": "no"}], "data": null}')
    assert d('{"errors": [{"message": "no"}], "data": {"user": null}}')
    assert d('{"errors": [{"message": "no"}]}')
    assert not d('{"errors": [{"message": "partial"}], "data": {"user": {"id": 1}}}')
    assert not d('{"data": {"user": null}}')
    assert not d("<html>403</html>")
    assert d('[{"errors": [1], "data": null}, {"errors": [1]}]')
    assert not d('[{"errors": [1], "data": null}, {"data": {"a": 1}}]')


if __name__ == "__main__":
    test_gql_op_parser()
    test_gql_request_forms()
    test_gql_denied()
    test_sarif_masks_secrets()
    test_graphql_end_to_end()
    test_cli_sarif_and_skip_note()
    print("OK")
