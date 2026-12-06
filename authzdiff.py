#!/usr/bin/env python3
"""AuthzDiff: replay HAR requests as other identities and flag access-control gaps.

Capture traffic as user A (HAR), list other identities (user B, anon) in a JSON
config, and AuthzDiff replays every in-scope request as each of them, compares
the responses with A's and writes a Markdown report. Stdlib only.
"""
import argparse
import difflib
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

# Only GET by default: it changes nothing and has a body to compare. HEAD and OPTIONS
# (CORS preflight) return empty 2xx bodies for anyone and would all read as LIKELY.
SAFE_METHODS = {"GET"}
# accept-encoding: urllib does not gunzip. if-*: cache validators from the browser turn
# every replay into a bodyless 304 and hide real access.
DROP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding",
                "if-none-match", "if-modified-since"}
MAX_DIFF_CHARS = 20000  # ponytail: similarity on the first 20k chars only; enough for API JSON
# A browser HAR is mostly assets; replaying them only adds PUBLIC/SAME noise.
STATIC_EXT = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3")
STATIC_TYPES = {"script", "stylesheet", "image", "font", "media", "manifest"}


def in_scope(url, scope):
    host = urlsplit(url).hostname or ""
    return host == scope or host.endswith("." + scope)


def is_static(entry):
    return (entry.get("_resourceType") in STATIC_TYPES
            or urlsplit(entry["request"]["url"]).path.lower().endswith(STATIC_EXT))


def load_requests(har_path, scope, unsafe=False):
    with open(har_path, encoding="utf-8-sig") as f:  # -sig: some exporters write a BOM
        entries = json.load(f)["log"]["entries"]
    out, seen = [], set()
    for e in entries:
        r = e["request"]
        method, url = r["method"].upper(), r["url"]
        if not in_scope(url, scope) or (method not in SAFE_METHODS and not unsafe) or is_static(e):
            continue
        if (method, url) in seen:
            continue
        seen.add((method, url))
        headers = {h["name"]: h["value"] for h in r.get("headers", [])
                   if not h["name"].startswith(":") and h["name"].lower() not in DROP_HEADERS}
        body = (r.get("postData") or {}).get("text")
        out.append({"method": method, "url": url, "headers": headers, "body": body})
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
    data = body.encode() if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return 0, f"<error: {e}>"


def swap_identity(headers, strip, identity):
    lowered = {s.lower() for s in strip} | {k.lower() for k in identity}
    out = {k: v for k, v in headers.items() if k.lower() not in lowered}
    out.update(identity)
    return out


def judge(base, other, markers, threshold):
    """Return (verdict, similarity, leaked markers) for one replay against the baseline."""
    (b_status, b_body), (o_status, o_body) = base, other
    if not 200 <= o_status < 300:
        return "BLOCKED", 0.0, []
    leaked = [m for m in markers if m in o_body and m in b_body]
    sim = difflib.SequenceMatcher(None, b_body[:MAX_DIFF_CHARS], o_body[:MAX_DIFF_CHARS]).ratio()
    if leaked:
        return "LEAK", sim, leaked
    if not 200 <= b_status < 300:
        return "CHECK", sim, []  # other identity got 2xx where A did not
    return ("LIKELY" if sim >= threshold else "CHECK"), sim, []


def _is_id(token):
    return token.isdigit() or (len(token) >= 8 and any(c.isdigit() for c in token)
                               and all(c.isalnum() or c in "-_" for c in token))


def has_object_id(url):
    """True if the path or query carries something that looks like an object ID.

    ponytail: heuristic on the URL only; IDs in a POST/GraphQL body are not seen.
    """
    s = urlsplit(url)
    values = [v.split("=", 1)[-1] for v in s.query.split("&") if v]
    return any(_is_id(t) for t in s.path.split("/") + values)


def refine(row, identities):
    """Turn LIKELY into PUBLIC (anon sees it too) or SAME (no ID in the URL: session-scoped)."""
    res = row["results"]
    if any(not identities[n] and res[n]["verdict"] == "LIKELY" for n in res):
        for r in res.values():
            if r["verdict"] == "LIKELY":
                r["verdict"] = "PUBLIC"
    elif not has_object_id(row["url"]):
        for r in res.values():
            if r["verdict"] == "LIKELY":
                r["verdict"] = "SAME"


def run(requests, config, opener, delay=1.0, threshold=0.9):
    strip = config.get("strip", ["Cookie", "Authorization"])
    extra = config.get("extra_headers", {})
    markers = config.get("markers", [])
    rows = []
    for i, r in enumerate(requests):
        base_headers = {**r["headers"], **extra}
        base = send(opener, r["method"], r["url"], base_headers, r["body"])
        row = {"method": r["method"], "url": r["url"], "base_status": base[0], "results": {}}
        for name, identity in config["identities"].items():
            time.sleep(delay)
            other = send(opener, r["method"], r["url"],
                         swap_identity(base_headers, strip, identity), r["body"])
            verdict, sim, leaked = judge(base, other, markers, threshold)
            row["results"][name] = {"status": other[0], "verdict": verdict,
                                    "similarity": round(sim, 2), "leaked": leaked}
        refine(row, config["identities"])
        rows.append(row)
        if i < len(requests) - 1:
            time.sleep(delay)
    return rows


RANK = {"LEAK": 0, "LIKELY": 1, "CHECK": 2, "SAME": 3, "PUBLIC": 4, "BLOCKED": 5}


def path(url):
    s = urlsplit(url)
    return (s.path + ("?" + s.query if s.query else "")).replace("|", "\\|")


def report(rows, identities):
    lines = ["# AuthzDiff report", "",
             "Baseline: the identity in the HAR (A). LEAK = one of A's markers is in another "
             "identity's response; LIKELY = 2xx, object ID in the URL, body very similar to A's; "
             "CHECK = 2xx but different, look by hand; SAME = similar but no ID in the URL, "
             "probably the user's own data; PUBLIC = anonymous sees it too; BLOCKED = non-2xx.", ""]
    dead = sum(not 200 <= row["base_status"] < 300 for row in rows)
    if dead:
        lines += [f"> **Warning:** A's own replay is not 2xx on {dead} request(s). The HAR "
                  "session may have expired; BLOCKED on those rows proves nothing.", ""]
    findings = sorted(((RANK[res["verdict"]], name, row, res)
                       for row in rows for name, res in row["results"].items()
                       if res["verdict"] in ("LEAK", "LIKELY")), key=lambda t: t[0])
    lines += ["## Findings", ""]
    if not findings:
        lines.append("None.")
    for _, name, row, res in findings:
        extra = f", leaked: {', '.join(res['leaked'])}" if res["leaked"] else ""
        lines.append(f"- **{res['verdict']}** `{row['method']} {path(row['url'])}` "
                     f"as {name}: {res['status']} (similarity {res['similarity']}{extra})")
    lines += ["", "## All requests", "",
              "| # | Request | A | " + " | ".join(identities) + " |",
              "| --- | --- | --- | " + " | ".join("---" for _ in identities) + " |"]
    for i, row in enumerate(rows, 1):
        cells = [f"{row['results'][n]['verdict']} {row['results'][n]['status']}" for n in identities]
        lines.append(f"| {i} | `{row['method']} {path(row['url'])}` | {row['base_status']} | "
                     + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("har", help="HAR captured as user A")
    p.add_argument("-c", "--config", required=True, help="identities JSON (keep it out of git)")
    p.add_argument("-s", "--scope", required=True, help="target host; subdomains included")
    p.add_argument("-o", "--out", default="authzdiff-report.md")
    p.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    p.add_argument("--threshold", type=float, default=0.9, help="similarity for LIKELY")
    p.add_argument("--unsafe", action="store_true",
                   help="also replay non-GET methods (POST/PUT/DELETE can change data)")
    p.add_argument("--proxy", help="e.g. http://127.0.0.1:8080 for Burp")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (Burp CA)")
    a = p.parse_args(argv)

    with open(a.config, encoding="utf-8") as f:
        config = json.load(f)
    reqs = load_requests(a.har, a.scope, a.unsafe)
    print(f"{len(reqs)} in-scope requests, {len(config['identities'])} identities", file=sys.stderr)
    rows = run(reqs, config, make_opener(a.proxy, a.insecure), a.delay, a.threshold)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(report(rows, list(config["identities"])))
    hits = sum(r["verdict"] in ("LEAK", "LIKELY") for row in rows for r in row["results"].values())
    print(f"report: {a.out}, findings: {hits}", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
