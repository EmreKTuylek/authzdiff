#!/usr/bin/env python3
"""AuthzDiff: replay HAR requests as other identities and flag access-control gaps.

Capture traffic as user A (HAR), list other identities (user B, anon) in a JSON
config, and AuthzDiff replays every in-scope request as each of them, compares
the responses with A's and writes a Markdown report. Stdlib only.
"""
import argparse
import difflib
import http.client
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, unquote, urlsplit

# Only GET by default: it changes nothing and has a body to compare. HEAD and OPTIONS
# (CORS preflight) return empty 2xx bodies for anyone and would all read as LIKELY,
# so they are skipped even with --unsafe.
SAFE_METHODS = {"GET"}
NEVER_METHODS = {"HEAD", "OPTIONS"}
# GETs that still change state: replaying /logout as A and B kills both sessions and turns
# every later row into a false BLOCKED. Matched against path and query.
DANGEROUS = (r"log-?out|sign-?out|log-?off|revoke|unsubscribe|delete|remove|destroy|"
             r"callback|/oauth|reset|confirm|activate|verify")
# Credentials removed from A's request before an identity's own are added.
DEFAULT_STRIP = ["Cookie", "Authorization", "Proxy-Authorization", "X-API-Key", "X-Auth-Token",
                 "X-Access-Token", "X-CSRF-Token", "X-XSRF-Token"]
SECRET_PARAM = re.compile(r"token|key|sig|secret|session|auth|code|pass", re.I)
MAX_READ = 2 * 1024 * 1024  # never pull a whole backup.zip into memory
# accept-encoding: urllib does not gunzip. if-*: cache validators from the browser turn
# every replay into a bodyless 304 and hide real access.
DROP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding",
                "if-none-match", "if-modified-since"}
MAX_DIFF_CHARS = 20000  # ponytail: similarity on the first 20k chars only; enough for API JSON
# A browser HAR is mostly assets; replaying them only adds PUBLIC/SAME noise.
STATIC_EXT = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3")
STATIC_TYPES = {"script", "stylesheet", "image", "font", "media", "manifest"}


def in_scope(url, scope, subdomains=False):
    """Exact host by default: B's cookie must not reach a third-party CNAME on a subdomain."""
    s, scope = urlsplit(url), scope.lower()
    host = (s.hostname or "").lower()
    if s.scheme not in ("http", "https"):
        return False
    return host == scope or (subdomains and host.endswith("." + scope))


def is_static(entry):
    return (entry.get("_resourceType") in STATIC_TYPES
            or urlsplit(entry["request"]["url"]).path.lower().endswith(STATIC_EXT))


def is_cache_hit(entry):
    """Served from the browser cache or never sent: often no headers, so not a real request."""
    return bool(entry.get("_fromCache")) or (entry.get("response") or {}).get("status") == 0


def merge_headers(har_headers):
    """HTTP/2 HARs split Cookie into one entry per cookie; a dict would keep only the last."""
    out, names = {}, {}
    for h in har_headers:
        name = h["name"]
        low = name.lower()
        if name.startswith(":") or low in DROP_HEADERS:
            continue
        if low in names:
            sep = "; " if low == "cookie" else ", "
            out[names[low]] += sep + h["value"]
        else:
            names[low] = name
            out[name] = h["value"]
    return out


# --- GraphQL: read-only replay of `query` operations ----------------------------------------
# Comments and string literals, so a "mutation" inside a string or a comment does not count.
GQL_NOISE = re.compile(r'"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|#[^\n]*')
GQL_LITERAL_ARG = re.compile(r'(\w+)\s*:\s*("(?:[^"\\\n]|\\.)*"|-?\d+)')
GQL_DENIED_REASON = "GraphQL errors, no data"
GQL_INTROSPECTION = re.compile(r"\b__(schema|type)\b")
# ponytail: pagination arguments are numbers too; skipped so `posts(first: 10)` is not an ID
GQL_NOT_ID = {"first", "last", "limit", "offset", "page", "size", "count", "take", "skip",
              "perpage", "pagesize"}


def gql_operations(query):
    """[(type, name)] of each top-level definition. Shorthand `{ ... }` is ("query", None)."""
    text, depth, head, ops = GQL_NOISE.sub(" ", query), 0, "", []
    for c in text:
        if c == "{" and depth == 0:
            m = re.match(r"\s*(\w*)\s*(\w*)", head)
            ops.append((m[1] or "query", m[2] or None))
            head = ""
        if c in "{(":
            depth += 1
        elif c in "})":
            depth -= 1
        elif depth == 0:
            head += c
    return ops


def gql_op(query, operation_name=None):
    """(type, name) of the operation the server would run, or None if unclear (then skip)."""
    ops = [o for o in gql_operations(query) if o[0] != "fragment"]
    if operation_name:
        ops = [o for o in ops if o[1] == operation_name]
    elif len(ops) > 1:
        return None  # several operations, no operationName: the server rejects it anyway
    return ops[0] if len(ops) == 1 else None


def _json_maybe(value):
    """GET params and some clients send variables/extensions as a JSON string."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def gql_ids(op):
    """Values in variables and inline literal arguments that look like object IDs."""
    out, stack = [], [(None, _json_maybe(op.get("variables")))]
    query = GQL_NOISE.sub(lambda m: m[0] if m[0].startswith('"') else " ", op["query"])
    stack += [(k, _json_maybe(v) if v.startswith('"') else int(v))
              for k, v in GQL_LITERAL_ARG.findall(query)]
    while stack:
        key, x = stack.pop()
        if key and key.lower() in GQL_NOT_ID:
            continue
        if isinstance(x, dict):
            stack.extend(x.items())
        elif isinstance(x, list):
            stack.extend((key, v) for v in x)
        elif isinstance(x, (str, int)) and not isinstance(x, bool) and _is_id(str(x)):
            out.append(str(x))
    return out


def gql_parse(method, url, body, content_type=""):
    """The GraphQL operations a request carries (a list, batches included), or None."""
    if method == "GET":
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        if "query" not in q and "persistedQuery" not in q.get("extensions", ""):
            return None
        return [q]
    if method != "POST" or not body:
        return None
    if "application/graphql" in content_type.lower():
        return [{"query": body}]
    try:
        data = json.loads(body)
    except ValueError:
        return None
    items = data if isinstance(data, list) else [data]
    persisted = lambda x: "persistedQuery" in (_json_maybe(x.get("extensions")) or {})
    if items and all(isinstance(x, dict) and (isinstance(x.get("query"), str) or persisted(x))
                     for x in items):
        return items
    return None


def gql_request(method, url, body, content_type=""):
    """None if not GraphQL. Else {"skip": reason} or {"label", "ids", "key"} for a replay."""
    ops = gql_parse(method, url, body, content_type)
    if ops is None:
        return None
    labels, ids = [], []
    for op in ops:
        if not isinstance(op.get("query"), str):
            return {"skip": "persisted query (hash only, cannot tell if read-only)"}
        found = gql_op(op["query"], op.get("operationName"))
        if not found:
            return {"skip": "unparsed or ambiguous operation"}
        if found[0] != "query":  # mutation or subscription: never sent, the whole batch too
            return {"skip": found[0]}
        if GQL_INTROSPECTION.search(GQL_NOISE.sub(" ", op["query"])):
            return {"skip": "introspection"}
        labels.append(" ".join(filter(None, found)))
        ids += gql_ids(op)
    s = urlsplit(url)
    key = json.dumps([[op.get("operationName") or op["query"], _json_maybe(op.get("variables"))]
                      for op in ops], sort_keys=True, default=str)
    return {"label": ", ".join(labels), "ids": ids,
            "key": (method, s._replace(query="", fragment="").geturl(), key)}


def gql_denied(body):
    """GraphQL refuses with HTTP 200: an `errors` array and no data (null, {} or all-null)."""
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    docs = doc if isinstance(doc, list) else [doc]

    def denied(d):
        data = d.get("data") if isinstance(d, dict) else None
        return (isinstance(d, dict) and bool(d.get("errors"))
                and (not data or isinstance(data, dict) and all(v is None for v in data.values())))
    return bool(docs) and all(denied(d) for d in docs)


def _ids(row):
    return (row.get("graphql") or {}).get("ids", ())


def label(row):
    """`/graphql (query getUser)` for GraphQL rows (the GET query string is noise), else path."""
    gql = row.get("graphql")
    if not gql:
        return path(row["url"])
    return urlsplit(row["url"]).path.replace("|", "\\|") + f" ({gql['label']})"


def load_requests(har_path, scope, unsafe=False, subdomains=False, exclude=DANGEROUS,
                  graphql=True, skipped=None):
    with open(har_path, encoding="utf-8-sig") as f:  # -sig: some exporters write a BOM
        entries = json.load(f)["log"]["entries"]
    danger = re.compile(exclude, re.I) if exclude else None
    out, seen = [], set()
    for e in entries:
        r = e["request"]
        method, url = r["method"].upper(), r["url"]
        if (not in_scope(url, scope, subdomains) or method in NEVER_METHODS
                or is_static(e) or is_cache_hit(e)):
            continue
        body = (r.get("postData") or {}).get("text")
        ctype = (r.get("postData") or {}).get("mimeType") or next(
            (h["value"] for h in r.get("headers", []) if h["name"].lower() == "content-type"), "")
        gql = gql_request(method, url, body, ctype) if graphql else None
        if gql and "skip" in gql:  # never sent, not even with --unsafe
            if skipped is not None:
                skipped[gql["skip"]] = skipped.get(gql["skip"], 0) + 1
            continue
        if method not in SAFE_METHODS and not unsafe and not gql:
            continue
        s = urlsplit(url)
        if danger and danger.search(s.path + "?" + s.query):
            continue
        key = gql.pop("key") if gql else (method, url, body)
        if key in seen:
            continue
        seen.add(key)
        out.append({"method": method, "url": url, "headers": merge_headers(r.get("headers", [])),
                    "body": body, **({"graphql": gql} if gql else {})})
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect (usually to login) is itself the answer


def make_opener(proxy=None, insecure=False):
    handlers = [_NoRedirect()]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def send(opener, method, url, headers, body, timeout=15):
    """Return (status, body). A redirect's body is its Location, so two identical redirects
    (say to the same presigned S3 URL) compare as equal. Status 0 means no response."""
    try:
        data = body.encode() if body else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read(MAX_READ).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                return e.code, f"<redirect {e.headers.get('Location', '')}>"
            return e.code, e.read(MAX_READ).decode("utf-8", "replace")
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError,
            ValueError) as e:  # ValueError covers UnicodeEncodeError from non-ASCII headers
        return 0, f"<error: {e}>"


def swap_identity(headers, strip, identity):
    lowered = {s.lower() for s in strip} | {k.lower() for k in identity}
    out = {k: v for k, v in headers.items() if k.lower() not in lowered}
    out.update(identity)
    return out


def judge(base, other, markers, threshold):
    """Return (verdict, similarity, leaked markers) for one replay against the baseline."""
    (b_status, b_body), (o_status, o_body) = base, other
    same_redirect = 300 <= o_status < 400 and o_status == b_status and o_body == b_body
    if not (200 <= o_status < 300 or same_redirect):
        return "BLOCKED", 0.0, []
    base_ok = 200 <= b_status < 300 or same_redirect
    # With a dead baseline, A's marker in the other response is still A's data.
    leaked = [m for m in markers if m in o_body and (m in b_body or not base_ok)]
    sim = difflib.SequenceMatcher(None, b_body[:MAX_DIFF_CHARS], o_body[:MAX_DIFF_CHARS]).ratio()
    if leaked:
        return "LEAK", sim, leaked
    if not base_ok:
        return "CHECK", sim, []  # other identity got 2xx where A did not
    return ("LIKELY" if sim >= threshold else "CHECK"), sim, []


PREFIXED_ID = re.compile(r"^[A-Za-z]{1,12}[_:-]\d+$")  # ord_42, user-7, org:123


def _is_id(token):
    token = unquote(token)
    stem = token.rsplit(".", 1)[0] if "." in token else token  # 26.json, 1042.pdf
    return (stem.isdigit() or bool(PREFIXED_ID.match(stem))
            or (len(stem) >= 8 and (any(c.isdigit() for c in stem) or stem.endswith("="))
                and all(c.isalnum() or c in "-_=+/" for c in stem)))  # UUID, hash, base64


def has_object_id(url, extra=()):
    """True if the path or query (or `extra`, GraphQL variables) carries an object ID.

    ponytail: heuristic; IDs in a plain (non-GraphQL) POST body are not seen.
    """
    s = urlsplit(url)
    values = [v.split("=", 1)[-1] for v in s.query.split("&") if v]
    return bool(extra) or any(_is_id(t) for t in s.path.split("/") + values)


def refine(row, identities, same=True):
    """Explain a LIKELY. Anonymous sees it too: PUBLIC, or ANON when the URL names an object
    (an IDOR with no auth at all). No object ID in the URL: SAME, each user's own data.
    same=False keeps those as LIKELY, for admin-vs-user (BFLA) runs."""
    res = row["results"]
    has_id = has_object_id(row["url"], _ids(row))
    anon = {n for n in res if not identities[n]}
    if any(res[n]["verdict"] == "LIKELY" for n in anon):
        for n, r in res.items():
            if r["verdict"] == "LIKELY":
                r["verdict"] = "ANON" if has_id and n in anon else "PUBLIC"
    elif not has_id and same:
        for r in res.values():
            if r["verdict"] == "LIKELY":
                r["verdict"] = "SAME"


MIN_MARKER_LEN = 6  # ponytail: strings only; short values and numbers collide by chance


def json_strings(body):
    """Leaf strings of a JSON body long enough to identify someone. Not JSON: empty set."""
    try:
        stack = [json.loads(body)]
    except ValueError:
        return set()
    out = set()
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, str) and len(x) >= MIN_MARKER_LEN:
            out.add(x)
    return out


def learn_markers(base, base_again, others):
    """Values that belong to A, read off a session-scoped endpoint (/me, /whoami).

    Every identity gets its own data there, so a string that is in A's response twice
    (stable, not a timestamp or nonce) and in nobody else's response is A's own.
    """
    stable = json_strings(base[1]) & json_strings(base_again[1])
    return {s for s in stable if not any(s in body for _, body in others)}


def run(requests, config, opener, delay=1.0, threshold=0.9, learn=True, same=True):
    strip = config.get("strip", DEFAULT_STRIP)
    extra = config.get("extra_headers", {})
    markers = config.get("markers", [])
    identities = config["identities"]
    rows, bodies, learned = [], [], set()
    for i, r in enumerate(requests):
        base_headers = {**r["headers"], **extra}
        base = send(opener, r["method"], r["url"], base_headers, r["body"])
        row = {"method": r["method"], "url": r["url"], "base_status": base[0], "results": {},
               **({"graphql": r["graphql"]} if r.get("graphql") else {})}
        if r.get("graphql") and gql_denied(base[1]):
            row["base_denied"] = True  # A's own replay refused: the HAR session may be dead
        others = {}
        for name, identity in identities.items():
            time.sleep(delay)
            other = others[name] = send(opener, r["method"], r["url"],
                                        swap_identity(base_headers, strip, identity), r["body"])
            verdict, sim, leaked = judge(base, other, markers, threshold)
            row["results"][name] = {"status": other[0], "verdict": verdict,
                                    "similarity": round(sim, 2), "leaked": leaked}
            if r.get("graphql") and verdict not in ("BLOCKED", "LEAK") and gql_denied(other[1]):
                row["results"][name].update(verdict="BLOCKED", reason=GQL_DENIED_REASON)
        refine(row, identities, same)
        if (learn and 200 <= base[0] < 300 and not has_object_id(r["url"], _ids(r))
                and any(200 <= s < 300 for s, _ in others.values())):
            time.sleep(delay)
            again = send(opener, r["method"], r["url"], base_headers, r["body"])
            learned |= learn_markers(base, again, list(others.values()))
        rows.append(row)
        bodies.append((base[1], others))
        if i < len(requests) - 1:
            time.sleep(delay)

    # second pass: A's learned values showing up in someone else's response. Anonymous seeing
    # them is a LEAK too: they were absent from anonymous's response on the learning endpoint.
    for row, (b_body, others) in zip(rows, bodies):
        for name, res in row["results"].items():
            body = others[name][1]
            hits = sorted(m for m in learned if m in body and m in b_body)
            if hits and res["verdict"] not in ("BLOCKED", "LEAK"):
                res["verdict"], res["leaked"] = "LEAK", hits
    return rows


RANK = {"LEAK": 0, "ANON": 1, "LIKELY": 2, "CHECK": 3, "SAME": 4, "PUBLIC": 5, "BLOCKED": 6}
FINDINGS = ("LEAK", "ANON", "LIKELY")


def mask_url(url):
    """Hide values of token-like query parameters so a report never carries A's secrets."""
    s = urlsplit(url)
    if not s.query:
        return url
    parts = []
    for p in s.query.split("&"):
        k, eq, v = p.partition("=")
        parts.append(f"{k}=***" if eq and SECRET_PARAM.search(k) else p)
    return s._replace(query="&".join(parts)).geturl()


def path(url):
    s = urlsplit(mask_url(url))
    return (s.path + ("?" + s.query if s.query else "")).replace("|", "\\|")


def report(rows, identities):
    lines = ["# AuthzDiff report", "",
             "Baseline: the identity in the HAR (A). LEAK = one of A's markers is in another "
             "identity's response; ANON = anonymous gets A's response on a URL with an object ID "
             "(public, or an IDOR with no auth at all); "
             "LIKELY = 2xx, object ID in the URL, body very similar to A's; "
             "CHECK = 2xx but different, look by hand; SAME = similar but no ID in the URL, "
             "probably the user's own data; PUBLIC = anonymous sees it too; BLOCKED = non-2xx.", ""]
    dead = sum(not 200 <= row["base_status"] < 300 or "base_denied" in row for row in rows)
    if dead:
        lines += [f"> **Warning:** A's own replay is not 2xx on {dead} request(s). The HAR "
                  "session may have expired; BLOCKED on those rows proves nothing.", ""]
    findings = sorted(((RANK[res["verdict"]], name, row, res)
                       for row in rows for name, res in row["results"].items()
                       if res["verdict"] in FINDINGS), key=lambda t: t[0])
    lines += ["## Findings", ""]
    if not findings:
        lines.append("None.")
    for _, name, row, res in findings:
        extra = f", leaked: {', '.join(res['leaked'])}" if res["leaked"] else ""
        lines.append(f"- **{res['verdict']}** `{row['method']} {label(row)}` "
                     f"as {name}: {res['status']} (similarity {res['similarity']}{extra})")
    lines += ["", "## All requests", "",
              "| # | Request | A | " + " | ".join(identities) + " |",
              "| --- | --- | --- | " + " | ".join("---" for _ in identities) + " |"]
    for i, row in enumerate(rows, 1):
        cells = [f"{row['results'][n]['verdict']} {row['results'][n]['status']}"
                 + (f" ({row['results'][n]['reason']})" if row['results'][n].get("reason") else "")
                 for n in identities]
        lines.append(f"| {i} | `{row['method']} {label(row)}` | {row['base_status']} | "
                     + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


RULE_TEXT = {
    "LEAK": "A marker of A's appears in another identity's response",
    "ANON": "The anonymous identity gets A's response on a request with an object ID",
    "LIKELY": "2xx, object ID in the request, body very similar to A's",
}


def sarif(rows):
    """SARIF 2.1.0 log of the findings (LEAK, ANON, LIKELY) for code-scanning dashboards."""
    results = []
    for row in rows:
        for name, res in row["results"].items():
            v = res["verdict"]
            if v not in FINDINGS:
                continue
            extra = f", leaked: {', '.join(res['leaked'])}" if res["leaked"] else ""
            results.append({
                "ruleId": v, "ruleIndex": FINDINGS.index(v),
                "level": "error" if v == "LEAK" else "warning",
                "message": {"text": f"{v}: {row['method']} {label(row)} as {name}: "
                                    f"{res['status']} (similarity {res['similarity']}{extra}). "
                                    f"{RULE_TEXT[v]}."},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": mask_url(row["url"])}}}],
            })
    rules = [{"id": v, "name": v.title(), "shortDescription": {"text": RULE_TEXT[v]},
              "defaultConfiguration": {"level": "error" if v == "LEAK" else "warning"}}
             for v in FINDINGS]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "AuthzDiff", "rules": rules}},
                      "results": results}]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("har", help="HAR captured as user A")
    p.add_argument("-c", "--config", required=True, help="identities JSON (keep it out of git)")
    p.add_argument("-s", "--scope", required=True, help="target host, matched exactly")
    p.add_argument("--subdomains", action="store_true",
                   help="also replay to subdomains of --scope (B's cookie goes there too)")
    p.add_argument("--exclude", default=DANGEROUS,
                   help="regex on path+query to skip; default skips logout/delete/oauth-like "
                        "GETs. Pass '' to disable")
    p.add_argument("--dry-run", action="store_true", help="list what would be replayed, send nothing")
    p.add_argument("--no-same", action="store_true",
                   help="keep LIKELY on ID-less URLs (admin vs user / BFLA runs)")
    p.add_argument("-o", "--out", default="authzdiff-report.md")
    p.add_argument("--json", help="also write the raw results as JSON to this path")
    p.add_argument("--sarif", help="also write the findings as SARIF 2.1.0 to this path")
    p.add_argument("--no-graphql", action="store_true",
                   help="treat GraphQL like any other request: no POST query replay, "
                        "no mutation/introspection filter")
    p.add_argument("--no-learn", action="store_true",
                   help="do not learn A's markers from ID-less endpoints")
    p.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    p.add_argument("--threshold", type=float, default=0.9, help="similarity for LIKELY")
    p.add_argument("--unsafe", action="store_true",
                   help="also replay non-GET methods (POST/PUT/DELETE can change data)")
    p.add_argument("--proxy", help="e.g. http://127.0.0.1:8080 for Burp")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (Burp CA)")
    a = p.parse_args(argv)

    with open(a.config, encoding="utf-8") as f:
        config = json.load(f)
    skipped = {}
    reqs = load_requests(a.har, a.scope, a.unsafe, a.subdomains, a.exclude,
                         graphql=not a.no_graphql, skipped=skipped)
    print(f"{len(reqs)} in-scope requests, {len(config['identities'])} identities", file=sys.stderr)
    if skipped:
        print("GraphQL skipped: " + ", ".join(f"{n} {k}" for k, n in sorted(skipped.items())),
              file=sys.stderr)
    strip = {s.lower() for s in config.get("strip", DEFAULT_STRIP)}
    if reqs and not any(strip & {k.lower() for k in r["headers"]} for r in reqs):
        print("warning: no request in the HAR carries a credential header. Chrome's default "
              "export is sanitized: enable 'Allow to generate HAR with sensitive data' in "
              "DevTools settings, then use 'Export HAR (with sensitive data)'.", file=sys.stderr)
    if a.dry_run:
        for r in reqs:
            print(f"{r['method']} {mask_url(r['url'])}"
                  + (f" ({r['graphql']['label']})" if r.get("graphql") else ""))
        return 0
    rows = run(reqs, config, make_opener(a.proxy, a.insecure), a.delay, a.threshold,
               learn=not a.no_learn, same=not a.no_same)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(report(rows, list(config["identities"])))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump([{**row, "url": mask_url(row["url"])} for row in rows], f, indent=2)
    if a.sarif:
        with open(a.sarif, "w", encoding="utf-8") as f:
            json.dump(sarif(rows), f, indent=2)
    hits = sum(r["verdict"] in FINDINGS for row in rows for r in row["results"].values())
    print(f"report: {a.out}, findings: {hits}", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
