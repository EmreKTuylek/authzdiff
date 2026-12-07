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
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urlsplit

# Only GET by default: it changes nothing and has a body to compare. HEAD and OPTIONS
# (CORS preflight) return empty 2xx bodies for anyone and would all read as LIKELY,
# so they are skipped even with --unsafe.
SAFE_METHODS = {"GET"}
NEVER_METHODS = {"HEAD", "OPTIONS"}
# GETs that still change state: replaying /logout as A and B kills both sessions and turns
# every later row into a false BLOCKED. Matched against path and query.
DANGEROUS = (r"log-?out|sign-?out|log-?off|revoke|unsubscribe|delete|remove|destroy|"
             r"callback|/oauth|reset|confirm|activate|verify|"
             r"/socket\.io/|/sockjs/|"  # long-polling transports: session-bound noise, no data
             r"/(log-?in|sign-?in)\b")  # A's login POST sent with B's cookie can turn B into A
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
        # secrets too: ids end up in --json, and a token variable is not an object ID
        if key and (key.lower() in GQL_NOT_ID or is_secret_key(key)):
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
    def persisted(x):  # a REST body may carry "extensions": 101
        ext = _json_maybe(x.get("extensions"))
        return isinstance(ext, dict) and "persistedQuery" in ext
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
            if method == "GET" and len(ops) == 1:
                return None  # /search?query=laptop: a REST GET, not GraphQL
            return {"skip": "unparsed or ambiguous operation"}
        if found[0] != "query":  # mutation or subscription: never sent, the whole batch too
            return {"skip": found[0]}
        if GQL_INTROSPECTION.search(GQL_NOISE.sub(" ", op["query"])):
            return {"skip": "introspection"}
        labels.append(" ".join(filter(None, found)))
        ids += gql_ids(op)
    s = urlsplit(url)
    # the query text too: same name, different inline literal (order(id: 1) vs order(id: 2))
    key = json.dumps([[op.get("operationName"), " ".join(op["query"].split()),
                       _json_maybe(op.get("variables"))] for op in ops],
                     sort_keys=True, default=str)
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


def as_get(url, body, content_type):
    """The URL with a form or flat JSON body moved into the query string, for retrying a
    refused POST as GET (role checks that only guard POST). None if the body does not fit."""
    if not body:
        return None
    ctype = (content_type or "").lower()
    if "x-www-form-urlencoded" in ctype:
        params = parse_qsl(body, keep_blank_values=True)
    elif "json" in ctype:
        try:
            data = json.loads(body)
        except ValueError:
            return None
        if not isinstance(data, dict) or any(isinstance(v, (dict, list)) for v in data.values()):
            return None
        params = [(k, json.dumps(v) if isinstance(v, bool) or v is None else str(v))
                  for k, v in data.items()]
    else:
        return None
    s = urlsplit(url)
    query = "&".join(filter(None, [s.query, urlencode(params)]))
    return s._replace(query=query).geturl()


def judge(base, other, markers, threshold, volatile=()):
    """Return (verdict, similarity, leaked markers) for one replay against the baseline."""
    (b_status, b_body), (o_status, o_body) = base, other
    same_redirect = 300 <= o_status < 400 and o_status == b_status and o_body == b_body
    if not (200 <= o_status < 300 or same_redirect):
        return "BLOCKED", 0.0, []
    base_ok = 200 <= b_status < 300 or same_redirect
    # With a dead baseline, A's marker in the other response is still A's data.
    leaked = [m for m in markers if m in o_body and (m in b_body or not base_ok)]
    sim = similarity(b_body, o_body, volatile)[0]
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
    """Leaf strings of a JSON body long enough to identify someone. Not JSON: empty set.
    Values under credential-like keys are left out: a learned marker is printed in the
    report, and a secret that leaks is EXPOSED (key name only) instead."""
    try:
        stack = [(None, json.loads(body))]
    except ValueError:
        return set()
    out = set()
    while stack:
        key, x = stack.pop()
        if isinstance(x, dict):
            stack.extend(x.items())
        elif isinstance(x, list):
            stack.extend((key, v) for v in x)
        elif (isinstance(x, str) and len(x) >= MIN_MARKER_LEN
              and not (key and is_secret_key(key))):
            out.add(x)
    return out


def learn_markers(base, base_again, others):
    """Values that belong to A, read off a session-scoped endpoint (/me, /whoami).

    Every identity gets its own data there, so a string that is in A's response twice
    (stable, not a timestamp or nonce) and in nobody else's response is A's own.
    """
    stable = json_strings(base[1]) & json_strings(base_again[1])
    return {s for s in stable if not any(s in body for _, body in others)}


# --- structural JSON comparison -------------------------------------------------------------

def flatten(x, path=()):
    """JSON value -> {path: leaf}. Empty containers are leaves, so {"items": []} has one path."""
    if isinstance(x, dict) and x:
        items = x.items()
    elif isinstance(x, list) and x:
        items = enumerate(x)
    else:
        return {path: x}
    out = {}
    for k, v in items:
        out.update(flatten(v, path + (k,)))
    return out


def _leaf(path):
    """Last key name on a path ("nonce" for ("data", 0, "nonce")); list indices are skipped."""
    return next((k for k in reversed(path) if isinstance(k, str)), None)


def similarity(a, b, volatile=()):
    """(score, details). Both JSON: key-set Jaccard x share of equal values on the shared
    paths, values under a `volatile` key name ignored. Same template with someone else's data
    scores low, same data with a new timestamp scores high. Otherwise difflib on the text."""
    try:
        fa, fb = flatten(json.loads(a)), flatten(json.loads(b))
    except (ValueError, RecursionError):
        ratio = difflib.SequenceMatcher(None, a[:MAX_DIFF_CHARS], b[:MAX_DIFF_CHARS]).ratio()
        return ratio, {"comparator": "text"}
    ka, kb = set(fa), set(fb)
    keys = len(ka & kb) / len(ka | kb)  # never 0/0: flatten always returns one path at least
    common = [p for p in ka & kb if _leaf(p) not in volatile]
    # type check: 1 == True and 1 == 1.0 in Python, not in the API
    values = (sum(fa[p] == fb[p] and type(fa[p]) is type(fb[p]) for p in common) / len(common)
              if common else 1.0)
    return keys * values, {"comparator": "json", "keys": round(keys, 2), "values": round(values, 2)}


def volatile_keys(a, a_again):
    """Key names whose value changed between two replays of A's own request (nonce, time)."""
    try:
        fa, fb = flatten(json.loads(a)), flatten(json.loads(a_again))
    except (ValueError, RecursionError):
        return set()
    return {_leaf(p) for p in set(fa) & set(fb) if fa[p] != fb[p]} - {None}


SENSITIVE_KEY = re.compile(r"^(pass(word|wd)?|.*_password|secret|.*_secret|api_?key|private_?key|"
                           r"access_?token|refresh_?token|auth_?token|ssn|cvv|card_?num(ber)?)$", re.I)


def is_secret_key(key):
    return bool(SENSITIVE_KEY.match(key)) or "token" in key.lower()


MASKED = re.compile(r"[*•]|redact|hidden|masked|^x+$|^null$|^none$", re.I)
LOGIN_URL = re.compile(r"log-?in|sign-?in|auth|sso|session", re.I)  # ponytail: path heuristic


def sensitive_fields(a_body, other_body, public=True):
    """Credential-like fields (password, api_key, secret...) that another identity receives
    with the very values A gets: excessive data exposure (OWASP API3), whatever the auth
    verdict. Key names only, never the values, so the report does not repeat the secret.
    `public`: anonymous gets this response too, so prose values are UI text, not secrets."""
    try:
        fa, fo = flatten(json.loads(a_body)), flatten(json.loads(other_body))
    except (ValueError, RecursionError):
        return []
    return sorted({_leaf(p) for p, v in fo.items()
                   if SENSITIVE_KEY.match(_leaf(p) or "") and _secret_value(_leaf(p), v, public)
                   and fa.get(p) == v})


def _secret_value(key, v, public=True):
    """A value that could be a real secret. Not: empty, booleans, masks (****1111, [REDACTED])
    and UI text from translation files (LABEL_PASSWORD: "Password", "Forgot your password?").
    In a public response (a translation file) a value with spaces is prose, not a secret;
    behind login it may be one (a private note). ponytail: public passphrases are missed."""
    if isinstance(v, bool) or not isinstance(v, (str, int)) or v in ("", 0):
        return False
    if isinstance(v, int):
        return True
    return not (MASKED.search(v) or (public and any(c.isspace() for c in v))
                or v.lower().strip("?.!:") in key.lower().split("_"))


def run(requests, config, opener, delay=1.0, threshold=0.9, learn=True, same=True,
        peers=None, exclude=DANGEROUS):
    strip = config.get("strip", DEFAULT_STRIP)
    extra = config.get("extra_headers", {})
    markers = config.get("markers", [])
    identities = config["identities"]
    rows, bodies, learned, volatile = [], [], set(), set()
    for i, r in enumerate(requests):
        base_headers = {**r["headers"], **extra}
        base = send(opener, r["method"], r["url"], base_headers, r["body"])
        row = {"method": r["method"], "url": r["url"], "base_status": base[0], "results": {},
               **({"graphql": r["graphql"]} if r.get("graphql") else {}),
               **({"redirect": base[1][len("<redirect "):-1]}
                  if base[1].startswith("<redirect ") else {})}
        if r.get("graphql") and gql_denied(base[1]):
            row["base_denied"] = True  # A's own replay refused: the HAR session may be dead
        others = {}
        for name, identity in identities.items():
            time.sleep(delay)
            headers = swap_identity(base_headers, strip, identity)
            other = others[name] = send(opener, r["method"], r["url"], headers, r["body"])
            verdict, sim, leaked = judge(base, other, markers, threshold, volatile)
            swapped = None
            # refused as POST: retry once as GET, which some role checks forget to guard
            if verdict == "BLOCKED" and r["method"] == "POST" and not r.get("graphql"):
                ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
                url = as_get(r["url"], r["body"], ctype)
                if url:
                    time.sleep(delay)
                    alt = send(opener, "GET", url, {k: v for k, v in headers.items()
                               if k.lower() not in ("content-type", "content-length")}, None)
                    v2 = judge(base, alt, markers, threshold, volatile)
                    # CHECK is usually the form page GET renders, not the action: ignore it
                    if v2[0] in ("LIKELY", "LEAK"):
                        other = others[name] = alt
                        (verdict, sim, leaked), swapped = v2, "GET"
            row["results"][name] = {"status": other[0], "verdict": verdict,
                                    "similarity": round(sim, 2), "leaked": leaked,
                                    "compare": similarity(base[1], other[1], volatile)[1],
                                    **({"method": swapped} if swapped else {})}
            if r.get("graphql") and verdict not in ("BLOCKED", "LEAK") and gql_denied(other[1]):
                row["results"][name].update(verdict="BLOCKED", reason=GQL_DENIED_REASON)
        refine(row, identities, same)
        # BLOCKED, not status: a GraphQL refusal is a 200 whose error body would make every
        # string of A's look like A's own
        if (learn and 200 <= base[0] < 300 and not has_object_id(r["url"], _ids(r))
                and not row.get("base_denied")
                and any(v["verdict"] != "BLOCKED" for v in row["results"].values())):
            time.sleep(delay)
            again = send(opener, r["method"], r["url"], base_headers, r["body"])
            learned |= learn_markers(base, again, list(others.values()))
            volatile |= volatile_keys(base[1], again[1])
        rows.append(row)
        bodies.append((base[1], others))
        if i < len(requests) - 1:
            time.sleep(delay)

    # A learned value that anonymous reads on an ID-less page (a user directory, a public
    # feed) is public, not A's secret. Anonymous on an object URL does not count: that is
    # exactly the no-auth IDOR, and it stays ANON/LEAK.
    anon = [n for n, ident in identities.items() if not ident]
    for r, (_, others) in zip(requests, bodies):
        if not has_object_id(r["url"], _ids(r)):
            for n in anon:
                if 200 <= others[n][0] < 300:
                    learned = {m for m in learned if m not in others[n][1]}

    # second pass: A's learned values showing up in someone else's response.
    for row, (b_body, others) in zip(rows, bodies):
        # anonymous gets it too (before this pass rewrites verdicts): prose there is UI text
        public = any(row["results"][n]["verdict"] in ("PUBLIC", "ANON")
                     for n in row["results"] if not identities.get(n))
        for name, res in row["results"].items():
            body = others[name][1]
            hits = sorted(m for m in learned if m in body and m in b_body)
            if hits and res["verdict"] not in ("BLOCKED", "LEAK"):
                res["verdict"], res["leaked"] = "LEAK", hits
            # only where the other identity got A's response (not its own, CHECK), since two
            # accounts can share a value by chance; equal values are still required
            exposed = (sensitive_fields(b_body, body, public)
                       if res["verdict"] in ("PUBLIC", "ANON", "LIKELY", "SAME") else [])
            if exposed:
                res["verdict"], res["leaked"] = "EXPOSED", exposed
    if peers:
        rows += peer_pass(rows, bodies, requests, peers, config, opener, delay, threshold,
                          list(markers) + sorted(learned), volatile, same, exclude)
    return rows


# --- peer HAR: B's own capture of the same app ----------------------------------------------

MAX_SWAP_SLOTS = 3  # ponytail: at most 3 single-ID swaps per pair; nested routes rarely go deeper


def route_key(method, url):
    """Route shape: method, path and query with object IDs replaced, so A's /orders/101 pairs
    with B's /orders/202."""
    s = urlsplit(url)
    path = "/".join("{id}" if _is_id(t) else t for t in s.path.split("/"))
    query = sorted(k + eq + ("{id}" if eq and _is_id(v) else v)
                   for k, eq, v in (p.partition("=") for p in s.query.split("&") if p))
    return method, path, "&".join(query)


def id_values(url):
    """Object IDs in a URL by position: path segment index, or "?key" for a query value."""
    s = urlsplit(url)
    ids = {i: t for i, t in enumerate(s.path.split("/")) if _is_id(t)}
    for p in s.query.split("&"):
        k, eq, v = p.partition("=")
        if eq and _is_id(v):
            ids["?" + k] = v
    return ids


def with_ids(url, ids):
    """url with the IDs at the given positions (keys as in id_values) replaced."""
    s = urlsplit(url)
    segs = s.path.split("/")
    for k, v in ids.items():
        if isinstance(k, int):
            segs[k] = v
    query = []
    for p in s.query.split("&") if s.query else []:
        k, eq, v = p.partition("=")
        query.append(k + "=" + ids["?" + k] if eq and "?" + k in ids else p)
    return s._replace(path="/".join(segs), query="&".join(query)).geturl()


def judge_peer(x, owner, caller, owner_marks, caller_marks, threshold, volatile=()):
    """Judge x, a caller's response on an object of owner's, when both their own responses on
    the route are known. Returns (verdict, similarity to owner's, to caller's own, hits).
    LIKELY: like the owner's and unlike the caller's. SAME: like the caller's own, or carries
    the caller's markers. CHECK: undecided, e.g. both own responses look the same."""
    if not 200 <= x[0] < 300:
        return "BLOCKED", 0.0, 0.0, []
    so = similarity(owner[1], x[1], volatile)[0] if 200 <= owner[0] < 300 else 0.0
    sc = similarity(caller[1], x[1], volatile)[0] if 200 <= caller[0] < 300 else 0.0
    hits = [m for m in owner_marks if m in x[1] and m in owner[1]]
    if hits:
        return "LEAK", so, sc, hits
    if so >= threshold > sc:
        return "LIKELY", so, sc, []
    if (sc >= threshold > so) or (so < threshold and any(m in x[1] for m in caller_marks)):
        return "SAME", so, sc, []
    return "CHECK", so, sc, []


def _key(method, url, headers, body):
    return method, url, tuple(sorted(headers.items())), body


def peer_pass(rows, bodies, requests, peers, config, opener, delay, threshold, a_marks,
              volatile, same=True, exclude=DANGEROUS):
    """Use each peer's own HAR. A's and the peer's requests are paired by route_key; routes
    only one side visited are skipped. Per pair:

    - control: the peer's own request with the peer's config credentials, its real baseline.
      A replay like the peer's own and unlike A's is measured SAME; like A's and unlike the
      peer's own is LIKELY even without an ID in the URL (basis "peer").
    - swap, only when the paired URLs differ in object IDs and both baselines are 2xx: A's
      credentials on the peer's URL, and with 2+ differing ID slots the peer's URL with one of
      A's IDs at a time (catches a parent ID that is checked while the child ID is not).

    The peer's markers are strings in its control responses that never occur in A's; they only
    sharpen SAME. Returns the swap rows ("via": "swap"). Every send waits `delay`, identical
    requests are sent once, and swapped URLs go through the `exclude` filter again."""
    strip, extra = config.get("strip", DEFAULT_STRIP), config.get("extra_headers", {})
    identities = config["identities"]
    danger = re.compile(exclude, re.I) if exclude else None
    cache, swaps, seen = {}, [], set()

    def fetch(method, url, headers, body):
        k = _key(method, url, headers, body)
        if k not in cache:
            time.sleep(delay)
            cache[k] = send(opener, method, url, headers, body)
        return cache[k]

    for name, preqs in peers.items():
        by_route = {}
        # ponytail: GraphQL rows share one URL, so route pairing would match unrelated queries;
        # they are left out until pairing by operation name is worth it.
        for p in preqs:
            if not p.get("graphql"):
                by_route.setdefault(route_key(p["method"], p["url"]), p)
        pairs = []
        for r, row, (b_body, others) in zip(requests, rows, bodies):
            p = None if r.get("graphql") else by_route.get(route_key(r["method"], r["url"]))
            if not p or name not in others:
                continue
            a_h = {**r["headers"], **extra}
            base = (row["base_status"], b_body)
            cache.setdefault(_key(r["method"], r["url"], a_h, r["body"]), base)
            cache.setdefault(_key(r["method"], r["url"], swap_identity(a_h, strip, identities[name]),
                                  r["body"]), others[name])
            a_ids, p_ids = id_values(r["url"]), id_values(p["url"])
            diff = [k for k in a_ids if k in p_ids and a_ids[k] != p_ids[k]]
            if not (200 <= others[name][0] < 300 or diff):
                continue  # replay blocked and no IDs to swap: nothing to measure
            own_h = swap_identity({**p["headers"], **extra}, strip, identities[name])
            control = fetch(p["method"], p["url"], own_h, p["body"])
            pairs.append((r, row, base, others[name], p, own_h, control, a_ids, diff, a_h))

        a_bodies = [b for b, _ in bodies]
        controls = [pr[6] for pr in pairs if 200 <= pr[6][0] < 300]
        p_marks = {s for c in controls for s in json_strings(c[1])
                   if not any(s in b for b in a_bodies)}

        for r, row, base, replay, p, own_h, control, a_ids, diff, a_h in pairs:
            res = row["results"][name]
            if res["verdict"] in ("LIKELY", "CHECK", "SAME") and 200 <= control[0] < 300:
                v, _, sc, _ = judge_peer(replay, base, control, a_marks, p_marks, threshold, volatile)
                res["own_similarity"] = round(sc, 2)
                if v == "LIKELY" or (v == "SAME" and same):
                    res["verdict"], res["basis"] = v, "peer"
            if not (diff and 200 <= base[0] < 300 and 200 <= control[0] < 300):
                continue
            anon_sees = any(row["results"][n]["verdict"] in ("PUBLIC", "ANON")
                            for n in row["results"] if not identities.get(n))
            # (caller, owner, url, headers, owner's own, caller's own, owner marks, caller marks)
            checks = [("A", name, p["url"], a_h, control, base, [], a_marks)]
            if len(diff) >= 2:
                checks += [(name, "A", with_ids(p["url"], {k: a_ids[k]}), own_h, base, control,
                            a_marks, p_marks) for k in diff[:MAX_SWAP_SLOTS]]
            for caller, owner, url, headers, o_own, c_own, om, cm in checks:
                s = urlsplit(url)
                if ((caller, p["method"], url) in seen
                        or (danger and danger.search(s.path + "?" + s.query))):
                    continue
                seen.add((caller, p["method"], url))
                x = fetch(p["method"], url, headers, p["body"])
                v, so, sc, hits = judge_peer(x, o_own, c_own, om, cm, threshold, volatile)
                if v == "LIKELY" and anon_sees:
                    v = "PUBLIC"  # anonymous reads A's object on this route: public data
                swaps.append({"method": p["method"], "url": url, "via": "swap",
                              "of": mask_url(r["url"]), "owner": owner, "base_status": o_own[0],
                              "results": {caller: {"status": x[0], "verdict": v,
                                                   "similarity": round(so, 2),
                                                   "own_similarity": round(sc, 2),
                                                   "leaked": hits}}})
    return swaps


RANK = {"LEAK": 0, "EXPOSED": 1, "ANON": 2, "LIKELY": 3, "CHECK": 4, "SAME": 5, "PUBLIC": 6,
        "BLOCKED": 7}
FINDINGS = ("LEAK", "EXPOSED", "ANON", "LIKELY")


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
             "identity's response; EXPOSED = credential-like fields (password, api_key...) reach "
             "another identity with A's values; "
             "ANON = anonymous gets A's response on a URL with an object ID "
             "(public, or an IDOR with no auth at all); "
             "LIKELY = 2xx, object ID in the URL, body very similar to A's; "
             "CHECK = 2xx but different, look by hand; SAME = similar but no ID in the URL, "
             "probably the user's own data; PUBLIC = anonymous sees it too; BLOCKED = non-2xx. "
             "`*` = measured against the peer's own response from its HAR (--peer).", ""]
    swaps = [row for row in rows if row.get("via") == "swap"]
    rows = [row for row in rows if row.get("via") != "swap"]
    # an action's redirect (302 -> /admin) is A's normal answer; a bounce to login is not
    dead = sum((not 200 <= row["base_status"] < 300
                and not (row.get("redirect") and not LOGIN_URL.search(row["redirect"])))
               or "base_denied" in row for row in rows)
    if dead:
        lines += [f"> **Warning:** A's own replay is not 2xx on {dead} request(s). The HAR "
                  "session may have expired; BLOCKED on those rows proves nothing.", ""]
    findings = sorted(((RANK[res["verdict"]], name, row, res)
                       for row in rows + swaps for name, res in row["results"].items()
                       if res["verdict"] in FINDINGS), key=lambda t: t[0])
    lines += ["## Findings", ""]
    if not findings:
        lines.append("None.")
    for _, name, row, res in findings:
        what = "fields" if res["verdict"] == "EXPOSED" else "leaked"
        extra = f", {what}: {', '.join(res['leaked'])}" if res["leaked"] else ""
        tag = f" [swap, {row['owner']}'s object]" if row.get("via") == "swap" else ""
        if res.get("method"):
            tag += f" [refused as {row['method']}, accepted as {res['method']}]"
        lines.append(f"- **{res['verdict']}** `{row['method']} {label(row)}` "
                     f"as {name}{tag}: {res['status']} (similarity {res['similarity']}{extra})")
    lines += ["", "## All requests", "",
              "| # | Request | A | " + " | ".join(identities) + " |",
              "| --- | --- | --- | " + " | ".join("---" for _ in identities) + " |"]
    for i, row in enumerate(rows, 1):
        cells = [f"{row['results'][n]['verdict']}{'*' if row['results'][n].get('basis') else ''} "
                 f"{row['results'][n]['status']}"
                 + (f" ({row['results'][n]['reason']})" if row['results'][n].get("reason") else "")
                 + (f" as {row['results'][n]['method']}" if row['results'][n].get("method") else "")
                 for n in identities]
        lines.append(f"| {i} | `{row['method']} {label(row)}` | {row['base_status']} | "
                     + " | ".join(cells) + " |")
    if swaps:
        lines += report_swaps(swaps)
    return "\n".join(lines) + "\n"


RULE_TEXT = {
    "LEAK": "A marker of A's appears in another identity's response",
    "EXPOSED": "Credential-like fields reach another identity with the values A gets",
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


def report_swaps(swaps):
    lines = ["", "## ID swap (peer HAR)", "",
             "One object ID swapped between A's and the peer's URL for the same route. Owner = "
             "whose object the URL names; Owner's own = its status on its own request.", "",
             "| # | Request | Swapped from | Caller | Owner | Owner's own | Result |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for i, row in enumerate(swaps, 1):
        (caller, res), = row["results"].items()
        lines.append(f"| S{i} | `{row['method']} {path(row['url'])}` | `{path(row['of'])}` | {caller} "
                     f"| {row['owner']} | {row['base_status']} | {res['verdict']} {res['status']} |")
    return lines


def load_peers(parser, a, config):
    """--peer NAME=PATH -> {NAME: requests}, filtered exactly like A's HAR."""
    peers = {}
    for spec in a.peer:
        name, eq, har = spec.partition("=")
        if not eq or not config["identities"].get(name):
            parser.error(f"--peer {spec}: NAME must be an identity with credentials in the config")
        peers[name] = load_requests(har, a.scope, a.unsafe, a.subdomains, a.exclude)
        print(f"peer {name}: {len(peers[name])} in-scope requests", file=sys.stderr)
    return peers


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
    p.add_argument("--threshold", type=float, default=0.9,
                   help="similarity for LIKELY: JSON key overlap x equal-value share, else difflib")
    p.add_argument("--peer", action="append", default=[], metavar="NAME=PATH",
                   help="HAR captured by identity NAME of the config; pairs routes for measured "
                        "SAME and ID swaps. Repeatable")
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
    peers = load_peers(p, a, config)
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
               learn=not a.no_learn, same=not a.no_same, peers=peers, exclude=a.exclude)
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
