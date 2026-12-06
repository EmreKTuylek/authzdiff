# AuthzDiff

Find broken access control (IDOR / BOLA, BFLA) by replaying your own traffic as someone else.

Browse the target as **user A** and save the traffic as a HAR file. AuthzDiff replays every
in-scope request as **user B** and as an **anonymous** client, compares each response with A's,
and writes a Markdown report of the requests worth a manual look.

Single file, Python 3.9+ standard library only, no dependencies.

## Why

Testing authorization by hand means swapping cookies in Burp Repeater one request at a time.
Autorize does this inside Burp. AuthzDiff works from a HAR file, so it runs offline from any
browser, fits in a script, and leaves a report you can attach to your notes.

## How it compares

The idea (browse as A, replay as B and as anonymous, compare) is not new. What differs is how
AuthzDiff decides, and where it runs.

| Tool | Runs as | How it decides | Writes (POST/DELETE) |
| --- | --- | --- | --- |
| [Autorize](https://github.com/Quitten/Autorize) | Burp extension | Same status line, then user-defined enforcement detectors, then **exact** body equality. Any dynamic value (token, timestamp) gives "Is enforced???" | Yes |
| [Auth Analyzer](https://github.com/simioni87/auth_analyzer) | Burp extension | SAME (identical body), SIMILAR (same code, body length ±5%), DIFFERENT. Strong at extracting CSRF tokens and session values per role | Yes |
| [Caido Autorize](https://docs.caido.io/app/tutorials/autorize) | Caido plugin | ALLOW / DENY / UNCERTAIN, overridable with HTTPQL rules | Yes |
| [possession](https://github.com/bugsyhewitt/possession) | Go CLI | Owner baseline, verdict ladder with confidence bands, owner markers (optionally learned), many mutators. HAR, OpenAPI, Postman, Burp input; SARIF/JSON/Markdown out | Opt-in |
| **AuthzDiff** | One Python file, no dependencies | Similarity plus *why*: object ID in the URL (LIKELY vs SAME), anonymous column (PUBLIC), A's markers learned from `/me`-style endpoints (LEAK) | No, GET only by default |

Where AuthzDiff is the better pick: you have a HAR, not a running Burp; you want to read the
whole tool before pointing it at a bug bounty target (≈300 lines, stdlib only); you want a
report that explains each verdict instead of a confidence score. Where it is not: write
operations (BFLA), CSRF-token refresh, IDs carried in JSON or GraphQL bodies, OpenAPI input.
For those, use Auth Analyzer or possession.

## Usage

```bash
cp config.example.json config.json   # fill in B's session; config.json is git-ignored
python authzdiff.py capture.har -c config.json -s target.example.com
```

To see every replay in Burp's history, add `--proxy http://127.0.0.1:8080 --insecure`.

| Option | Default | Meaning |
| --- | --- | --- |
| `-s, --scope` | required | Target host. Subdomains are included, other hosts are skipped |
| `--delay` | `1.0` | Seconds between requests |
| `--threshold` | `0.9` | Body similarity needed for LIKELY |
| `--unsafe` | off | Also replay non-GET methods. **POST/PUT/DELETE can change data** |
| `-o, --out` | `authzdiff-report.md` | Report path |
| `--json` | off | Also write the raw results as JSON |
| `--no-learn` | off | Do not learn A's markers from ID-less endpoints |

The exit code is 1 when there is at least one LEAK or LIKELY, so the tool can gate a script.

### Config

```json
{
  "strip": ["Cookie", "Authorization"],
  "identities": { "B": {"Cookie": "session=..."}, "anon": {} },
  "extra_headers": {"X-Bug-Bounty": "your-h1-username"},
  "markers": ["user-a@example.com"]
}
```

- `strip`: headers removed from A's request before an identity's own headers are added. If the
  target authenticates with a custom header such as `X-Auth-Token`, add it here.
- `identities`: everyone to replay as. An empty object means no credentials at all.
- `extra_headers`: sent with every request, A's included. Use this for a program's required header.
- `markers` (optional): values that belong only to A (email, account ID). If one shows up in
  another identity's response, that row becomes a LEAK.

### Learned markers

You usually don't need to write markers. Endpoints without an object ID in the URL (`/me`,
`/whoami`, `/settings`) return each caller's own data, so AuthzDiff learns from them:

1. A is replayed twice. Only JSON string values that are identical both times are kept, which
   drops timestamps, nonces and CSRF tokens.
2. Values that also appear in B's or anon's response on the same endpoint are dropped (shared
   data such as a plan name).
3. What is left belongs to A. If any of it shows up in another identity's response anywhere
   else, that row is a LEAK, unless the anonymous identity sees it too (then it is public).

This costs one extra request per ID-less endpoint. Turn it off with `--no-learn`. Only strings
of 6+ characters are learned. Short values and numbers match by chance too often.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| **LEAK** | A marker of A's appears in the other identity's response. Strongest signal |
| **LIKELY** | 2xx, the URL carries an object ID, and the body is at least 90% similar to A's |
| **CHECK** | 2xx but the body differs. Look at it by hand |
| **SAME** | Similar body, but the URL has no object ID (`/me`, `/whoami`): most likely each user's own, identical-looking data |
| **PUBLIC** | The anonymous identity gets the same response, so the page is public |
| **BLOCKED** | Any non-2xx response, including a redirect to login |

Only LEAK and LIKELY are listed as findings. SAME and PUBLIC stay in the full table.

If A's own replay is not 2xx, the report warns at the top: the session in the HAR has probably
expired, and the BLOCKED results on those rows prove nothing.

## Safety defaults

- Only GET by default. It changes nothing and returns a body to compare.
- `--scope` is required, so third-party hosts in the HAR (analytics, CDNs) are never contacted.
- A 1-second delay between requests.
- Redirects are not followed, so a bounce to the login page counts as BLOCKED instead of a 200
  login page.
- Static assets (scripts, styles, images, fonts) are skipped, by extension and by Chrome's
  `_resourceType`, so a real browser HAR boils down to the API calls.
- The browser's `If-None-Match` / `If-Modified-Since` headers are dropped. Left in, they turn
  every replay into a bodyless 304 that hides real access.

Use it only on targets you are authorized to test, and within the program's rules.

## Demo: OWASP Juice Shop

I ran it against a local [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) v20.5.0
with two fresh accounts. User A got a basket item, an address and a card. 13 GET requests of
A's were replayed as B and as anonymous:

| Request | B | anon | Ground truth |
| --- | --- | --- | --- |
| `/rest/basket/6` (A's basket) | **LIKELY** | BLOCKED | Known IDOR: B reads A's basket |
| `/api/Users/26` (A's user record) | **LEAK** | BLOCKED | B reads A's email |
| `/api/Users` | **LEAK** | BLOCKED | Any user can list every user |
| `/api/Addresss/7`, `/api/Cards/7` | BLOCKED | BLOCKED | Owner check present |
| `/rest/user/whoami`, `/rest/order-history`, `/rest/wallet/balance`, `/rest/deluxe-membership` | SAME | – | B's own data |
| `/api/Products/1`, `/api/Feedbacks` | PUBLIC | PUBLIC | Public catalog |

3 findings, 3 real, no false positives. The same 3 come out with an empty `markers` list: A's
email is learned from `/rest/user/whoami` and both `/api/Users` rows become LEAK on their own. The first version reported 11 candidates: 7 were
"own data" or public pages. That run is what led to the SAME and PUBLIC verdicts.

The HAR was generated by a script calling the API as A, not captured from a browser.

## Test

```bash
python test_authzdiff.py
```

Spins up a local fake API with an IDOR endpoint, a correctly protected endpoint and a public
endpoint, then checks that each one gets the right verdict.

## Limitations

- The similarity check reads only the first 20,000 characters of each body.
- Object IDs are detected in the URL only (numbers, UUIDs, long tokens with digits). An IDOR
  whose ID sits in a POST or GraphQL body, or uses a name instead of an ID, shows up as SAME.
  Markers still catch it as LEAK.
- PUBLIC needs an identity with no credentials (`"anon": {}`) in the config.

## License

MIT
