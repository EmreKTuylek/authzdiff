## Benchmark

How often is AuthzDiff right, and how does its decision rule compare with the rules other
tools use? `bench/` measures it on two deliberately vulnerable APIs with hand-labelled ground
truth. Latest numbers: [RESULTS.md](RESULTS.md).

### Method

- **Targets:** OWASP Juice Shop v20.5.0 and OWASP VAmPI (`vulnerable=1`), both local.
- **Traffic:** `bench/setup.py` creates users A and B, gives each the same kind of objects
  (Juice Shop: basket item, address, card, recycle request, complaint; VAmPI: two books, one
  with an ID-like title and one with a plain name), and writes `a.har` (A reading A's objects),
  `b.har` (B reading the equivalent B objects in the same order, for a `--peer` option) and
  `config.json` (identities B and `anon`, **no markers**).
- **Ground truth:** `bench/labels/<target>.json`, one label per path pattern and identity, each
  with the line of source or README it rests on. Only GET-replayable read issues are labelled;
  VAmPI's write-only issues are listed as out of scope in its label file.
- **Unit:** one (request, identity) pair. Positive = AuthzDiff verdict in `FINDINGS`
  (LEAK, EXPOSED, ANON, LIKELY). Precision, recall and F1 per target and pooled.
- **Same responses for everyone:** the target is hit once. AuthzDiff's default run goes live
  and every response is recorded; the `--no-learn` run and the rule emulations read the same
  recording, so no approach sees a different server state.
- **Rule emulations, not the plugins:**
  - *Autorize rule*, from `checkBypass()` in its `authorization.py`, with no enforcement
    detectors (the default): different status, Enforced; same status and identical body,
    Bypassed (positive); otherwise "Is enforced???" (negative, and a variant counting it as
    positive).
  - *Auth Analyzer rule*, from its README: SAME (same status, identical body) and SIMILAR (same
    status, body length within ±5 %) are positive, DIFFERENT is not.

### Run it

```bash
# Juice Shop (resets its DB on start)
cd ../juice-shop && node build/app.js
# VAmPI, in its own venv; binds 127.0.0.1 with the debugger off
<vampi>/.venv/Scripts/python bench/run_vampi.py <vampi>

python bench/setup.py juiceshop bench/out/juiceshop
python bench/setup.py vampi bench/out/vampi
python bench/score.py --authzdiff authzdiff.py -o bench/out/results.md \
    juiceshop=bench/out/juiceshop vampi=bench/out/vampi
python bench/test_score.py   # scorer math, no server needed
```

`--authzdiff` takes any path, so the same labels score another version of the tool.
`bench/out/` holds live tokens and is git-ignored.

### Caveats

- **Two targets, 48 units, 11 positives.** Both are training apps where the IDORs are
  textbook ones (byte-identical bodies). Real APIs add timestamps and per-request noise that
  hurt exact-equality rules more than they show here.
- **Synthetic HARs.** Built from API calls, one request per endpoint, not from a browser.
  No static assets, no CSRF tokens, no cache headers.
- **Two fresh accounts look alike.** A and B have the same empty wallet, no orders and the same
  membership status, so per-user endpoints return identical bodies. That inflates FPs for the
  exact-equality rules; a lived-in account would differ more.
- **Labels are a judgement.** Unsure ones: VAmPI `/users/v1` and `/users/v1/{username}` show
  every user's email to anyone. VAmPI documents them as intended ("an unregistered user can see
  minimal information"), so they are labelled not vulnerable, but many testers would report
  them. `/books/v1` (owner usernames, no secrets) is labelled the same way. Juice Shop
  `/api/Users` as B is labelled vulnerable (any customer lists every account) although it is not
  one of Juice Shop's IDOR challenges.
- **Counting:** when anonymous can read an object, B's cell is counted as a separate
  vulnerable unit even though it is the same bug (`/api/Recycles/:id`).
- **Emulations, not plugins.** Autorize's enforcement detectors and Auth Analyzer's token
  extraction, which a careful user would configure, are not modelled; with them both tools
  would do better than shown.
