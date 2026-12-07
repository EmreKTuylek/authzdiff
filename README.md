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
| **AuthzDiff** | One Python file, no dependencies | Structural similarity plus *why*: object ID in the URL (LIKELY vs SAME), anonymous column (PUBLIC), A's markers learned from `/me`-style endpoints (LEAK), A's secrets in another identity's response (EXPOSED), B's own traffic as a baseline (`--peer`) | No, GET and GraphQL queries only by default |

### Measured, not claimed

On two deliberately vulnerable APIs with hand-labelled ground truth (48 request/identity units,
11 vulnerable), AuthzDiff's rule against the other tools' decision rules applied to the **same
recorded responses**:

| Approach | Precision | Recall | F1 |
| --- | --- | --- | --- |
| **AuthzDiff** (default, no markers configured) | **0.83** | 0.91 | **0.87** |
| Autorize rule (exact body equality) | 0.42 | 1.00 | 0.59 |
| Auth Analyzer rule (same status, length ±5 %) | 0.37 | 1.00 | 0.54 |

Exact-equality rules catch every textbook IDOR but also flag every page that looks the same for
two users. AuthzDiff gives up one unit (a resource anonymous can read too, reported on the anon
row instead) for a fifth of the false positives. Caveats, matter-of-factly: two training apps,
synthetic HARs, near-identical fresh accounts, and emulations of the plugins' documented rules,
not the plugins with their detectors configured. Method, labels and every row:
[bench/README.md](bench/README.md), [bench/RESULTS.md](bench/RESULTS.md).

Where AuthzDiff is the better pick: you have a HAR, not a running Burp; you want to read the
whole tool before pointing it at a bug bounty target (one file, stdlib only); you want a
report that explains each verdict instead of a confidence score; you want SARIF for CI. Where
it is not: write operations (BFLA), CSRF-token refresh, IDs carried in JSON request bodies,
OpenAPI input. For those, use Auth Analyzer or possession.

## Usage

```bash
cp config.example.json config.json   # fill in B's session; config.json is git-ignored
python authzdiff.py capture.har -c config.json -s target.example.com
```

To see every replay in Burp's history, add `--proxy http://127.0.0.1:8080 --insecure`.

| Option | Default | Meaning |
| --- | --- | --- |
| `-s, --scope` | required | Target host, matched exactly (case-insensitive). Other hosts are skipped |
| `--subdomains` | off | Also replay to subdomains. B's credentials go there too, so check the program's scope first |
| `--exclude` | logout, login, delete, oauth, reset… | Regex on path+query of requests to skip. `''` disables it |
| `--dry-run` | off | Print what would be replayed, send nothing |
| `--delay` | `1.0` | Seconds between requests |
| `--threshold` | `0.9` | Body similarity needed for LIKELY |
| `--unsafe` | off | Also replay POST/PUT/PATCH/DELETE. **They can change data**. A POST refused for another identity is retried once as GET (see [Method swap](#method-swap)) |
| `--no-same` | off | Keep LIKELY on URLs without an object ID. Use it for admin-vs-user (BFLA) runs |
| `--no-learn` | off | Do not learn A's markers from ID-less endpoints |
| `--peer NAME=PATH` | none | A HAR of identity NAME browsing its *own* objects. See [Peer HAR](#peer-har) |
| `--no-graphql` | off | Do not replay GraphQL queries |
| `-o, --out` | `authzdiff-report.md` | Report path |
| `--json` | off | Also write the raw results as JSON |
| `--sarif` | off | Also write the findings as SARIF 2.1.0 (GitHub code scanning, CI) |

The exit code is 1 when there is at least one finding (LEAK, EXPOSED, ANON or LIKELY), so the
tool can gate a script. Start with `--dry-run` on a new HAR.

### Config

```json
{
  "identities": { "B": {"Cookie": "session=..."}, "anon": {} },
  "extra_headers": {"X-Bug-Bounty": "your-h1-username"},
  "markers": ["user-a@example.com"]
}
```

- `strip` (optional): headers removed from A's request before an identity's own headers are
  added. The default covers `Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key`,
  `X-Auth-Token`, `X-Access-Token`, `X-CSRF-Token` and `X-XSRF-Token`. If the target uses
  another header, give the full list here.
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
   else, that row is a LEAK, for the anonymous identity too.

4. A value the anonymous identity also sees on an ID-less 2xx page (a public user directory)
   is not A's secret, and is dropped.

This costs one extra request per ID-less endpoint. Turn it off with `--no-learn`. Only strings
of 6+ characters are learned. Short values and numbers match by chance too often.

### Comparing bodies

JSON bodies are compared by structure, not by text: the share of keys both responses have,
times the share of those keys with equal values. Keys whose values change between A's own two
replays (timestamps, nonces, request IDs) are ignored. Non-JSON bodies fall back to a text
diff. So a response that differs from A's only in `generated_at` still reads as the same data.

### Peer HAR

B browsing B's own objects is the best baseline there is. Pass it with `--peer B=b.har`:

- Requests are paired by route shape (`/orders/17` with `/orders/42`). B's own request is
  replayed as a control. A replay of A's request that looks like B's control and unlike A's is
  a *measured* SAME (marked `*` in the report); one that looks like A's and unlike B's is
  LIKELY even without an ID in the URL.
- A's credentials are sent to B's URLs (`via: swap` rows), which tests the other direction.
  With two or more differing ID slots (`/users/2/orders/101`), one of A's IDs is swapped in at
  a time, which catches a parent ID that is checked while the child ID is not.
- GraphQL requests are not paired yet (they all share one URL).

### GraphQL

POST requests to a GraphQL endpoint are replayed only when every operation in them is a
`query`. Mutations, subscriptions, introspection and persisted-query hashes are skipped, so
GraphQL testing stays read-only without `--unsafe`. Object IDs are read from `variables`, and a
200 with `errors` and null `data` counts as BLOCKED (GraphQL's usual way to say no).

### Method swap

Some role checks guard only the method the UI uses. With `--unsafe`, when another identity's
POST is BLOCKED, AuthzDiff sends the same action once more as GET, with a form or flat JSON
body moved into the query string. The retry counts only if it gets A's own answer (LIKELY or
LEAK), so a GET that just renders the form page is not a bypass. The report marks such a row
`[refused as POST, accepted as GET]`.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| **LEAK** | A marker of A's appears in the other identity's response. Strongest signal |
| **EXPOSED** | A credential-like field (`password`, `secret`, `api_key`, `access_token`, `card_number`…) reaches the other identity with A's exact value. OWASP API3, excessive data exposure. Masked values (`****1111`) do not count, and the value itself never appears in the report |
| **ANON** | The anonymous identity gets A's response on a URL with an object ID. Either a public resource (a product page) or an IDOR with no auth at all. Look at it |
| **LIKELY** | 2xx, the URL carries an object ID, and the body is at least 90% similar to A's |
| **CHECK** | 2xx but the body differs. Look at it by hand |
| **SAME** | Similar body, but the URL has no object ID (`/me`, `/whoami`): most likely each user's own, identical-looking data |
| **PUBLIC** | The anonymous identity gets the same response on a URL without an object ID, so the page is public. B's cell on an ANON row is PUBLIC too |
| **BLOCKED** | Any non-2xx response, including a redirect to login. A redirect to the *same* place A was sent (a presigned download URL) is compared like a 2xx instead |

Only LEAK, EXPOSED, ANON and LIKELY are listed as findings. SAME and PUBLIC stay in the full table.

If A's own replay is not 2xx, the report warns at the top: the session in the HAR has probably
expired, and the BLOCKED results on those rows prove nothing. A's markers still count on those
rows: if B's response carries A's email, it is a LEAK either way.

## Safety defaults

- Only GET by default. It changes nothing and returns a body to compare. HEAD and OPTIONS are
  never replayed, not even with `--unsafe`: they return empty bodies that look like a match.
- GETs that still change state are skipped: `/logout` replayed as A and then as B would kill
  both sessions and turn every later row into a false BLOCKED. Same for delete, revoke,
  unsubscribe, OAuth callbacks and reset links. See `--exclude`.
- `--scope` is required and matches one host exactly. Third-party hosts in the HAR, and
  subdomains that may point at a third party (support, payments), never see B's credentials.
  Only `http` and `https` URLs are sent.
- A 1-second delay between requests.
- Token-like query values (`token`, `key`, `sig`, `session`, `code`…) are masked in the report
  and the JSON, so attaching a report to a bug report does not hand over A's session.
- Responses are read up to 2 MB. Network errors, cut-off responses and non-ASCII headers mark a
  row as status 0 instead of crashing the run.
- If no request in the HAR carries a credential header, you get a warning. Chrome's default
  export is sanitized and drops `Cookie` and `Authorization`. Enable "Allow to generate HAR
  with sensitive data" in DevTools settings, then use "Export HAR (with sensitive data)"
  ([Chromium change](https://chromium.googlesource.com/devtools/devtools-frontend/+/acd96a60464188fbf7c4476ec883ec65bba3dfdf)).
  That file holds your live session: keep it out of git (`*.har` is ignored here).
- HTTP/2 HARs that split `Cookie` into one header per cookie are merged back. Entries served
  from the browser cache are skipped.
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
| `/api/Products/1` | PUBLIC | **ANON** | Public catalog |
| `/api/Feedbacks` | PUBLIC | PUBLIC | Public feedback list |

The 3 real issues are found with an empty `markers` list: A's email is learned from
`/rest/user/whoami`, and both `/api/Users` rows become LEAK on their own. The fourth finding,
ANON on a product page, is a public resource. That is the price of not hiding IDORs that need
no login at all.

How it got here:

1. The first version reported 11 candidates. 8 were "own data" or public pages (6 endpoints), which led to
   the SAME and PUBLIC verdicts (3 findings, all real).
2. An independent review by a second model found that the PUBLIC rule also hid unauthenticated
   IDORs, and that a real browser HAR would break it in several places (split HTTP/2 cookies,
   `/logout` replay, subdomain scope). That review led to ANON and most of the safety defaults.

The HAR was generated by a script calling the API as A, not captured from a browser.

### A real browser HAR

Then a human browsed the same local Juice Shop in Chrome as a fresh user A: signed up, added
items to the basket, an address and a card, checked out, wrote a review. The export was
"Save all as HAR (with sensitive data)": 81 entries, most of them `304`s from the browser
cache. 21 GET requests were replayed as B and as anonymous.

What a real browser added that the synthetic HARs never had:

- **A translation file.** `/assets/i18n/en.json` came back EXPOSED: keys like
  `LABEL_PASSWORD` match the credential pattern and everyone gets the same value
  (`"Password"`). Fixed: in a response anonymous also gets, a value with spaces, or one that
  repeats the key's own word, is UI text, not a secret. Behind a login a sentence can still be
  a secret (VAmPI's private book notes), so the benchmark score did not move.
- **socket.io long-polling.** Session-bound (`sid`), no data, a `400` for anyone else. Now
  skipped by the default `--exclude`.
- **Cache validators** (`If-None-Match` on every entry) and the Chrome cookie export worked
  as designed: every baseline came back `200` with a body.

Result, 6 findings:

| Request | B | anon | Verdict |
| --- | --- | --- | --- |
| `/rest/basket/8` (A's basket) | **LIKELY** | BLOCKED | Real IDOR |
| `/rest/products/42/reviews` | **LEAK** | **LEAK** | A's email, learned from `/whoami`, is shown to anyone on a product's reviews. By design in Juice Shop, but a real exposure of A's address |
| `/rest/track-order/{id}` | PUBLIC | **ANON** | Order tracking needs no login, only the order ID. By design, worth a look |
| `/api/Products/6`, `/api/Deliverys/1` | PUBLIC | **ANON** | Public catalog data, the known cost of ANON |
| `/api/Addresss/9`, `/api/Cards/9` | BLOCKED | BLOCKED | Owner check present |

No false LEAK or EXPOSED. The 3 ANON rows are the trade-off described above.

### A PortSwigger lab: Referer-based access control (BFLA)

[This lab](https://portswigger.net/web-security/access-control/lab-referer-based-access-control)
lets an admin promote users with `GET /admin-roles?username=…&action=upgrade` and checks only
that the `Referer` points at the admin panel. Two Chrome HARs: `administrator` browsing the
admin panel and promoting `carlos`, and `wiener` logging in (only to supply its session).

```bash
python authzdiff.py admin.har -c config.json -s <lab-id>.web-security-academy.net --no-same
```

| Request | wiener | anon |
| --- | --- | --- |
| `/admin` | BLOCKED (401) | BLOCKED (401) |
| `/admin-roles?username=carlos&action=upgrade` | **LIKELY**: same `302 → /admin` as the admin | BLOCKED (401) |

One finding, and it is the lab's bug. Checked by hand: wiener with the admin page's `Referer`
gets `302 → /admin` (the upgrade runs), without it `401`. AuthzDiff finds it because it
replays A's request with A's non-credential headers, `Referer` included, and swaps only the
session. `--no-same` is needed here: the URL has no object ID, so without it the row would be
SAME. Redirects are compared by their `Location`, so a bounce to `/login` never matches.

Two things this lab changed in the report:

- A browser HAR also holds requests made *before* login, with the pre-login session. They come
  back as A's own redirect to `/login`, and the "session may have expired" warning counts them.
- The admin action itself answers `302 → /admin`. The warning used to count that as a dead
  session too. Now a redirect counts only when it points at a login-like path.

### Two more PortSwigger labs: the action is a POST

Same setup (admin HAR promoting `carlos`, wiener HAR for its session), now with `--unsafe`
because the admin action is a POST.

| Lab | Admin's requests replayed as wiener | Result |
| --- | --- | --- |
| [Method-based access control can be circumvented](https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented) | `POST /admin-roles` → 401, retried as `GET /admin-roles?username=carlos&action=upgrade` → `302 → /admin` | **LIKELY**, `[refused as POST, accepted as GET]` |
| [Multi-step process with no access control on one step](https://portswigger.net/web-security/access-control/lab-multi-step-process-with-no-access-control-on-one-step) | step 1 `POST /admin-roles` → 401; step 2 `POST /admin-roles` with `confirmed=true` → `302 → /admin` | **LIKELY** on step 2 only |

One finding per lab, each the lab's bug, each checked by hand (anonymous gets 401 on all of
them). The method-based one is found only because of [method swap](#method-swap), which was
written for it and tested on a fake app first.

What these HARs changed: with `--unsafe`, A's own `POST /login` (A's password in the body)
would have been replayed with wiener's cookie, which can log that session in as A and turn
every later row into a false finding. Login and sign-in requests are now in the default
`--exclude`.

## Test

```bash
python test_authzdiff.py   # core verdicts, safety defaults
python test_graphql.py     # GraphQL replay, SARIF
python test_swap.py        # --peer pairing and ID swap
python test_exposure.py    # EXPOSED, public-value filter
python test_method.py      # POST refused, GET accepted
python bench/test_score.py # benchmark scorer math
```

Each spins up a local fake API (an IDOR endpoint, a protected one, a public one, a debug
endpoint that leaks passwords…) and checks that each gets the right verdict.

## Limitations

- The similarity check reads only the first 20,000 characters of each body.
- Object IDs are detected in the URL and in GraphQL variables (numbers, UUIDs, long tokens
  with digits). An IDOR whose ID sits in a JSON POST body, or uses a name instead of an ID,
  shows up as SAME. Markers and EXPOSED still catch it.
- A learned value that the anonymous identity sees on an ID-less 2xx page is treated as public
  and dropped. If that page is itself a no-auth leak of A's data (an admin list without an ID),
  the row reads PUBLIC and later LEAKs of those values are missed. EXPOSED still fires on secrets.
- PUBLIC and ANON need an identity with no credentials (`"anon": {}`) in the config.
- With `--unsafe`, A's request is sent first. If it deletes or consumes the object, B's replay
  fails and a real IDOR reads as BLOCKED. Write-method testing is not this tool's strength.
- Tested on real browser HARs of local Juice Shop and three PortSwigger labs, not yet on a
  bug bounty target.

## License

MIT
