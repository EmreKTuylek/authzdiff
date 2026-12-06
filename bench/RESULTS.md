# Benchmark results

AuthzDiff `main` after 2395028 (public-value filter for learned markers, EXPOSED verdict, `--peer`),
default options (`--threshold 0.9`, learning on, no `markers`), `--no-learn` and `--peer B`,
run 2026-12-07 on Windows, Python 3.11.

- OWASP Juice Shop v20.5.0 (`node build/app.js`, fresh DB), 16 GET requests x {B, anon} = 32 units, 7 vulnerable.
- OWASP VAmPI erev0s/VAmPI@f16052d, `vulnerable=1`, 8 GET requests x {B, anon} = 16 units, 4 vulnerable.

The rule emulations (Autorize, Auth Analyzer) are re-implementations of each plugin's documented
decision rule applied to the same recorded responses, not the Burp extensions themselves.
Positive = a verdict in `FINDINGS` (LEAK, EXPOSED, ANON, LIKELY).

Reproduce: see `bench/README.md`. IDs in the URLs change on every setup run.

| Version | Overall P | R | F1 |
| --- | --- | --- | --- |
| 31b18b1 (first benchmark) | 0.59 | 0.91 | 0.71 |
| this run | 0.83 | 0.91 | **0.87** |
| Target | Approach | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| juiceshop | AuthzDiff default | 6 | 1 | 1 | 24 | 0.86 | 0.86 | 0.86 |
| juiceshop | AuthzDiff --no-learn | 4 | 1 | 3 | 24 | 0.80 | 0.57 | 0.67 |
| juiceshop | AuthzDiff --peer B | 6 | 1 | 1 | 24 | 0.86 | 0.86 | 0.86 |
| juiceshop | Autorize rule | 7 | 7 | 0 | 18 | 0.50 | 1.00 | 0.67 |
| juiceshop | Autorize rule (??? = positive) | 7 | 11 | 0 | 14 | 0.39 | 1.00 | 0.56 |
| juiceshop | Auth Analyzer rule | 7 | 10 | 0 | 15 | 0.41 | 1.00 | 0.58 |
| vampi | AuthzDiff default | 4 | 1 | 0 | 11 | 0.80 | 1.00 | 0.89 |
| vampi | AuthzDiff --no-learn | 4 | 1 | 0 | 11 | 0.80 | 1.00 | 0.89 |
| vampi | AuthzDiff --peer B | 4 | 1 | 0 | 11 | 0.80 | 1.00 | 0.89 |
| vampi | Autorize rule | 4 | 8 | 0 | 4 | 0.33 | 1.00 | 0.50 |
| vampi | Autorize rule (??? = positive) | 4 | 9 | 0 | 3 | 0.31 | 1.00 | 0.47 |
| vampi | Auth Analyzer rule | 4 | 9 | 0 | 3 | 0.31 | 1.00 | 0.47 |
| overall | AuthzDiff default | 10 | 2 | 1 | 35 | 0.83 | 0.91 | 0.87 |
| overall | AuthzDiff --no-learn | 8 | 2 | 3 | 35 | 0.80 | 0.73 | 0.76 |
| overall | AuthzDiff --peer B | 10 | 2 | 1 | 35 | 0.83 | 0.91 | 0.87 |
| overall | Autorize rule | 11 | 15 | 0 | 22 | 0.42 | 1.00 | 0.59 |
| overall | Autorize rule (??? = positive) | 11 | 20 | 0 | 17 | 0.35 | 1.00 | 0.52 |
| overall | Auth Analyzer rule | 11 | 19 | 0 | 18 | 0.37 | 1.00 | 0.54 |

Per row (FP/FN marks a wrong call; status = A/identity):

| Target | Request | Identity | Status | Truth | AuthzDiff default | AuthzDiff --no-learn | AuthzDiff --peer B | Autorize rule | Autorize rule (??? = positive) | Auth Analyzer rule |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| juiceshop | `/rest/basket/10` | B | 200/200 | vuln | LIKELY | LIKELY | LIKELY | Bypassed! | Bypassed! | SAME |
| juiceshop | `/rest/basket/10` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/BasketItems/13` | B | 200/200 | vuln | LIKELY | LIKELY | LIKELY | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/BasketItems/13` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/rest/user/whoami` | B | 200/200 | ok | CHECK | CHECK | SAME | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| juiceshop | `/rest/user/whoami` | anon | 200/200 | ok | CHECK | CHECK | CHECK | Is enforced??? | Is enforced??? **FP** | DIFFERENT |
| juiceshop | `/api/Addresss` | B | 200/200 | ok | CHECK | CHECK | SAME | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| juiceshop | `/api/Addresss` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Addresss/11` | B | 200/400 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Addresss/11` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Cards` | B | 200/200 | ok | CHECK | CHECK | SAME | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| juiceshop | `/api/Cards` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Cards/11` | B | 200/400 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Cards/11` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Recycles/14` | B | 200/200 | vuln | PUBLIC **FN** | PUBLIC **FN** | PUBLIC **FN** | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Recycles/14` | anon | 200/200 | vuln | ANON | ANON | ANON | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Complaints` | B | 200/200 | vuln | LEAK | SAME **FN** | LEAK | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Complaints` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/rest/order-history` | B | 200/200 | ok | SAME | SAME | SAME | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/order-history` | anon | 200/500 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Users` | B | 200/200 | vuln | LEAK | SAME **FN** | LEAK | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Users` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Users/30` | B | 200/200 | vuln | LEAK | LIKELY | LEAK | Bypassed! | Bypassed! | SAME |
| juiceshop | `/api/Users/30` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/api/Products/1` | B | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/api/Products/1` | anon | 200/200 | ok | ANON **FP** | ANON **FP** | ANON **FP** | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/api/Feedbacks` | B | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/api/Feedbacks` | anon | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/wallet/balance` | B | 200/200 | ok | SAME | SAME | SAME | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/wallet/balance` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| juiceshop | `/rest/deluxe-membership` | B | 200/200 | ok | SAME | SAME | SAME | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| juiceshop | `/rest/deluxe-membership` | anon | 200/400 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| vampi | `/` | B | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/` | anon | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/me` | B | 200/200 | ok | CHECK | CHECK | SAME | Is enforced??? | Is enforced??? **FP** | SIMILAR **FP** |
| vampi | `/me` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| vampi | `/users/v1` | B | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1` | anon | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1/alice3181` | B | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1/alice3181` | anon | 200/200 | ok | ANON **FP** | ANON **FP** | ANON **FP** | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/users/v1/_debug` | B | 200/200 | vuln | EXPOSED | EXPOSED | EXPOSED | Bypassed! | Bypassed! | SAME |
| vampi | `/users/v1/_debug` | anon | 200/200 | vuln | EXPOSED | EXPOSED | EXPOSED | Bypassed! | Bypassed! | SAME |
| vampi | `/books/v1` | B | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/books/v1` | anon | 200/200 | ok | PUBLIC | PUBLIC | PUBLIC | Bypassed! **FP** | Bypassed! **FP** | SAME **FP** |
| vampi | `/books/v1/report52108` | B | 200/200 | vuln | EXPOSED | EXPOSED | EXPOSED | Bypassed! | Bypassed! | SAME |
| vampi | `/books/v1/report52108` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |
| vampi | `/books/v1/alice-private-diary` | B | 200/200 | vuln | EXPOSED | EXPOSED | EXPOSED | Bypassed! | Bypassed! | SAME |
| vampi | `/books/v1/alice-private-diary` | anon | 200/401 | ok | BLOCKED | BLOCKED | BLOCKED | Enforced! | Enforced! | DIFFERENT |

## What the rows show

- **Exact-equality rules have perfect recall and poor precision.** Every true IDOR here returns
  a byte-identical body to B, so Autorize's "Bypassed!" and Auth Analyzer's SAME catch all 11.
  They also fire on everything else that is identical for two users: public pages and per-user
  endpoints whose data looks the same for two fresh accounts. Auth Analyzer's ±5 % length rule
  adds FPs on per-user endpoints whose bodies differ only in an email or ID.
- **AuthzDiff default: 1 FN, 2 FP**, all three by design:
  - FN `/api/Recycles/:id` as B: anonymous also reads it, so B's cell is PUBLIC and only the
    anon cell is reported (ANON). The issue is found, the B unit is not.
  - FP `/api/Products/1` and VAmPI `/users/v1/{username}` as anon: ANON on a public page,
    the known cost of not hiding IDORs that need no login.
- **What fixed the first run's 7 FPs:** the first benchmark learned A's username and email from
  `/me` and then flagged VAmPI's public listings that show them (6 FP). A learned value is now
  dropped when the anonymous identity sees it on an ID-less 2xx page: public data is not A's
  secret. That filter would have hidden `/users/v1/_debug` (every user's password, readable by
  anyone), so the same change added **EXPOSED**: a credential-like key (`password`, `secret`,
  `api_key`, `card_number`…) reaches another identity with A's exact value. EXPOSED also
  catches `/books/v1/{title}` (A's book secret) where the URL carries a title, not an ID.
  Masked values (`************1111`) do not count.
- **Learning still matters on Juice Shop.** Without it AuthzDiff misses `/api/Users` and
  `/api/Complaints` (list endpoints, no ID in the URL). On VAmPI EXPOSED now covers what
  learning used to, so `--no-learn` scores the same there.
- **`--peer B` changes no score here.** It turns `/rest/user/whoami` from CHECK into a
  measured SAME, which is not counted either way. With two fresh, near-identical accounts there
  is little for B's own traffic to disambiguate.