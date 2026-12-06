# Benchmark results

AuthzDiff `main` at 31b18b1, default options (`--threshold 0.9`, learning on, no `markers`)
and `--no-learn`, run 2026-12-07 on Windows, Python 3.11.

- OWASP Juice Shop v20.5.0 (`node build/app.js`, fresh DB), 16 GET requests x {B, anon} = 32 units, 7 vulnerable.
- OWASP VAmPI erev0s/VAmPI@f16052d, `vulnerable=1`, 8 GET requests x {B, anon} = 16 units, 4 vulnerable.

The rule emulations (Autorize, Auth Analyzer) are re-implementations of each plugin's documented
decision rule applied to the same recorded responses, not the Burp extensions themselves.

Reproduce: see `bench/README.md`. IDs in the URLs change on every setup run; the counts did
not change across two scoring runs on the same setup.
| Target | Approach | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| juiceshop | AuthzDiff default | 6 | 1 | 1 | 24 | 0.86 | 0.86 | 0.86 |
| juiceshop | AuthzDiff --no-learn | 4 | 1 | 3 | 24 | 0.80 | 0.57 | 0.67 |
| juiceshop | Autorize rule | 7 | 7 | 0 | 18 | 0.50 | 1.00 | 0.67 |
| juiceshop | Autorize rule (??? = positive) | 7 | 11 | 0 | 14 | 0.39 | 1.00 | 0.56 |
| juiceshop | Auth Analyzer rule | 7 | 10 | 0 | 15 | 0.41 | 1.00 | 0.58 |
| vampi | AuthzDiff default | 4 | 6 | 0 | 6 | 0.40 | 1.00 | 0.57 |
| vampi | AuthzDiff --no-learn | 1 | 1 | 3 | 11 | 0.50 | 0.25 | 0.33 |
| vampi | Autorize rule | 4 | 8 | 0 | 4 | 0.33 | 1.00 | 0.50 |
| vampi | Autorize rule (??? = positive) | 4 | 9 | 0 | 3 | 0.31 | 1.00 | 0.47 |
| vampi | Auth Analyzer rule | 4 | 9 | 0 | 3 | 0.31 | 1.00 | 0.47 |
| overall | AuthzDiff default | 10 | 7 | 1 | 30 | 0.59 | 0.91 | 0.71 |
| overall | AuthzDiff --no-learn | 5 | 2 | 6 | 35 | 0.71 | 0.45 | 0.56 |
| overall | Autorize rule | 11 | 15 | 0 | 22 | 0.42 | 1.00 | 0.59 |
| overall | Autorize rule (??? = positive) | 11 | 20 | 0 | 17 | 0.35 | 1.00 | 0.52 |
| overall | Auth Analyzer rule | 11 | 19 | 0 | 18 | 0.37 | 1.00 | 0.54 |

Per row (FP/FN marks a wrong call; status = A/identity):

| Target | Request | Identity | Status | Truth | AuthzDiff default | AuthzDiff --no-learn | Autorize rule | Autorize rule (??? = positive) | Auth Analyzer rule |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| juiceshop | `/rest/basket/6` | B | 200/200 | vuln | LIKELY | LIKELY | Bypassed! | Bypassed! | SAME |
| juiceshop | `/rest/basket/6` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/BasketItems/9` | B | 200/200 | vuln | LIKELY | LIKELY | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/BasketItems/9` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/rest/user/whoami` | B | 200/200 | ok | SAME | SAME | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| juiceshop | `/rest/user/whoami` | anon | 200/200 | ok | CHECK | CHECK | Is enforced??? | Is enforced??? **FP** | DIFFERENT |
| juiceshop | `/api/Addresss` | B | 200/200 | ok | CHECK | CHECK | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| juiceshop | `/api/Addresss` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Addresss/7` | B | 200/400 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Addresss/7` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Cards` | B | 200/200 | ok | SAME | SAME | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| juiceshop | `/api/Cards` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Cards/7` | B | 200/400 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Cards/7` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Recycles/10` | B | 200/200 | vuln | PUBLIC **FN** | PUBLIC **FN** | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Recycles/10` | anon | 200/200 | vuln | ANON | ANON | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Complaints` | B | 200/200 | vuln | LEAK | SAME **FN** | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Complaints` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/rest/order-history` | B | 200/200 | ok | SAME | SAME | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/order-history` | anon | 200/500 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Users` | B | 200/200 | vuln | LEAK | SAME **FN** | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Users` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Users/26` | B | 200/200 | vuln | LEAK | LIKELY | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Users/26` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Products/1` | B | 200/200 | ok | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/api/Products/1` | anon | 200/200 | ok | ANON **FP** | ANON **FP** | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/api/Feedbacks` | B | 200/200 | ok | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/api/Feedbacks` | anon | 200/200 | ok | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/wallet/balance` | B | 200/200 | ok | SAME | SAME | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/wallet/balance` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/rest/deluxe-membership` | B | 200/200 | ok | SAME | SAME | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/deluxe-membership` | anon | 200/400 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| vampi | `/` | B | 200/200 | ok | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/` | anon | 200/200 | ok | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/me` | B | 200/200 | ok | CHECK | CHECK | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| vampi | `/me` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| vampi | `/users/v1` | B | 200/200 | ok | LEAK **FP** | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1` | anon | 200/200 | ok | LEAK **FP** | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1/alice0903` | B | 200/200 | ok | LEAK **FP** | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1/alice0903` | anon | 200/200 | ok | LEAK **FP** | ANON **FP** | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1/_debug` | B | 200/200 | vuln | LEAK | PUBLIC **FN** | Bypassed! | Bypassed! | SAME |
| vampi | `/users/v1/_debug` | anon | 200/200 | vuln | LEAK | PUBLIC **FN** | Bypassed! | Bypassed! | SAME |
| vampi | `/books/v1` | B | 200/200 | ok | LEAK **FP** | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/books/v1` | anon | 200/200 | ok | LEAK **FP** | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/books/v1/report15146` | B | 200/200 | vuln | LEAK | LIKELY | Bypassed! | Bypassed! | SAME |
| vampi | `/books/v1/report15146` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| vampi | `/books/v1/alice-private-diary` | B | 200/200 | vuln | LEAK | SAME **FN** | Bypassed! | Bypassed! | SAME |
| vampi | `/books/v1/alice-private-diary` | anon | 200/401 | ok | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |

## What the rows show

- **Exact-equality rules have perfect recall and poor precision.** Every true IDOR here returns
  a byte-identical body to B, so Autorize's "Bypassed!" and Auth Analyzer's SAME catch all 11.
  They also fire on everything else that is identical for two users: public pages (`/`,
  `/api/Products/1`, `/api/Feedbacks`, `/books/v1`) and per-user endpoints whose data happens to
  look the same for two fresh accounts (`/rest/wallet/balance`, `/rest/order-history`,
  `/rest/deluxe-membership`). Auth Analyzer's ±5 % length rule adds FPs on per-user endpoints
  whose bodies differ only in an email or ID (`/rest/user/whoami`, `/api/Addresss`, `/api/Cards`, `/me`).
  Counting Autorize's "Is enforced???" as positive only adds FPs on this data.
- **AuthzDiff default: 1 FN, 7 FP.**
  - FN `/api/Recycles/:id` as B: anonymous also reads it, so B's cell is PUBLIC by design and
    only the anon cell is reported (ANON). The issue is found, the B unit is not.
  - FP `/api/Products/1` as anon: ANON on a public product page, the known cost of the ANON verdict.
  - 6 FP on VAmPI: A's username and email are learned from `/me`, and VAmPI shows both on
    endpoints that are public by design (`/users/v1`, `/users/v1/{username}`, `/books/v1`
    lists owner usernames). Those labels are debatable (see `bench/README.md`); counting them as
    vulnerable would turn these 6 FPs into TPs and the exact-equality rules' FPs on the same rows
    into TPs too.
- **Learning is what finds ID-less and name-keyed leaks.** Without it AuthzDiff misses
  `/api/Users`, `/api/Complaints` (list endpoints, no ID in the URL: SAME), `/users/v1/_debug`
  (PUBLIC: anon sees the same) and `/books/v1/alice-private-diary` (a title, not an ID: SAME).
  `--no-learn` has the best overall precision (0.71) but recall 0.45.
