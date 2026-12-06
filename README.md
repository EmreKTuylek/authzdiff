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
- `markers`: values that belong only to A (email, account ID). If one shows up in another
  identity's response, that row becomes a LEAK.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| **LEAK** | A marker of A's appears in the other identity's response. Strongest signal |
| **LIKELY** | 2xx and the body is at least 90% similar to A's. Often IDOR, sometimes just a public page: compare with the `anon` column |
| **CHECK** | 2xx but the body differs. Look at it by hand |
| **BLOCKED** | Any non-2xx response, including a redirect to login |

If A's own replay is not 2xx, the report warns at the top: the session in the HAR has probably
expired, and the BLOCKED results on those rows prove nothing.

## Safety defaults

- Only GET by default. It changes nothing and returns a body to compare.
- `--scope` is required, so third-party hosts in the HAR (analytics, CDNs) are never contacted.
- A 1-second delay between requests.
- Redirects are not followed, so a bounce to the login page counts as BLOCKED instead of a 200
  login page.
- The browser's `If-None-Match` / `If-Modified-Since` headers are dropped. Left in, they turn
  every replay into a bodyless 304 that hides real access.

Use it only on targets you are authorized to test, and within the program's rules.

## Test

```bash
python test_authzdiff.py
```

Spins up a local fake API with an IDOR endpoint, a correctly protected endpoint and a public
endpoint, then checks that each one gets the right verdict.

## Limitations

- The similarity check reads only the first 20,000 characters of each body.
- It cannot tell a public endpoint from an IDOR on its own. The `anon` column does that.
- Report text is in Turkish.
