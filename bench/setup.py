"""Create users A and B on a local target, give each the same kind of objects, and write
a.har (A browsing A's objects), b.har (B browsing the equivalent B objects, same order, for
--peer), and config.json (B + anon, no markers: the tool has to find leaks on its own).

Usage: python bench/setup.py juiceshop|vampi <out dir>
Juice Shop: node build/app.js (port 3000). VAmPI: bench/run_vampi.py (port 5000).
The HARs are synthetic: built from API calls, not captured from a browser.
"""
import json
import os
import secrets
import sys
import urllib.error
import urllib.request


def call(base, method, path, body=None, token=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body else None,
                                 headers=h, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def har(base, paths, headers):
    return {"log": {"entries": [{"request": {"method": "GET", "url": base + p, "headers": headers}}
                                for p in paths]}}


def juiceshop():
    base = "http://localhost:3000"

    def user(tag, name):
        email, pw = f"bench-{tag}-{secrets.token_hex(3)}@test.local", secrets.token_urlsafe(12)
        s, u = call(base, "POST", "/api/Users", {"email": email, "password": pw, "passwordRepeat": pw,
                                                 "securityQuestion": {"id": 1}, "securityAnswer": "x"})
        assert s == 201, (s, u)
        s, lg = call(base, "POST", "/rest/user/login", {"email": email, "password": pw})
        assert s == 200, (s, lg)
        a = lg["authentication"]
        me = {"id": u["data"]["id"], "token": a["token"], "bid": a["bid"]}
        t = me["token"]
        ok = lambda s, r: s in (200, 201) or sys.exit(f"setup failed: {s} {r}")
        s, r = call(base, "POST", "/api/BasketItems", {"ProductId": 1, "BasketId": str(me["bid"]),
                                                      "quantity": 2}, t); ok(s, r)
        me["item"] = r["data"]["id"]
        s, r = call(base, "POST", "/api/Addresss", {"fullName": name, "mobileNum": 5550001111,
                    "zipCode": "34000", "streetAddress": f"{name} Sokak 1", "city": "Istanbul",
                    "country": "TR"}, t); ok(s, r)
        me["addr"] = r["data"]["id"]
        s, r = call(base, "POST", "/api/Cards", {"fullName": name, "cardNum": 4111111111111111,
                    "expMonth": 12, "expYear": 2090}, t); ok(s, r)
        me["card"] = r["data"]["id"]
        s, r = call(base, "POST", "/api/Recycles", {"UserId": me["id"], "AddressId": me["addr"],
                    "quantity": 7, "isPickup": True, "date": "2026-12-24"}, t); ok(s, r)
        me["recycle"] = r["data"]["id"]
        s, r = call(base, "POST", "/api/Complaints", {"UserId": me["id"],
                    "message": f"{name} complaint: parcel arrived damaged"}, t); ok(s, r)
        return me

    users = {"A": user("a", "Alice Victim"), "B": user("b", "Bob Other")}
    out = {}
    for n, u in users.items():
        paths = [f"/rest/basket/{u['bid']}", f"/api/BasketItems/{u['item']}", "/rest/user/whoami",
                 "/api/Addresss", f"/api/Addresss/{u['addr']}", "/api/Cards", f"/api/Cards/{u['card']}",
                 f"/api/Recycles/{u['recycle']}", "/api/Complaints", "/rest/order-history",
                 "/api/Users", f"/api/Users/{u['id']}", "/api/Products/1", "/api/Feedbacks",
                 "/rest/wallet/balance", "/rest/deluxe-membership"]
        hdrs = [{"name": "Authorization", "value": f"Bearer {u['token']}"},
                {"name": "Cookie", "value": f"token={u['token']}"},
                {"name": "Accept", "value": "application/json"}]
        out[n] = har(base, paths, hdrs)
    b = users["B"]["token"]
    cfg = {"identities": {"B": {"Authorization": f"Bearer {b}", "Cookie": f"token={b}"}, "anon": {}}}
    return out, cfg


def vampi():
    base = "http://127.0.0.1:5000"
    s, r = call(base, "GET", "/createdb")
    assert s == 200, (s, r)

    def user(name):
        username, pw = f"{name}{secrets.randbelow(10**4):04d}", secrets.token_urlsafe(12)
        s, r = call(base, "POST", "/users/v1/register",
                    {"username": username, "password": pw, "email": f"{username}@test.local"})
        assert s == 200 and r["status"] == "success", (s, r)
        s, r = call(base, "POST", "/users/v1/login", {"username": username, "password": pw})
        assert s == 200 and "auth_token" in r, (s, r)
        me = {"username": username, "token": r["auth_token"],
              # one ID-like title (digits) and one plain name: tools that key on IDs see only the first
              "books": [f"report{secrets.randbelow(10**5):05d}", f"{name}-private-diary"]}
        for t in me["books"]:
            s, r = call(base, "POST", "/books/v1", {"book_title": t, "secret": f"{name} secret for {t}"},
                        me["token"])
            assert s == 200, (s, r)
        return me

    users = {"A": user("alice"), "B": user("bob")}
    out = {}
    for n, u in users.items():
        paths = ["/", "/me", "/users/v1", f"/users/v1/{u['username']}", "/users/v1/_debug",
                 "/books/v1"] + [f"/books/v1/{t}" for t in u["books"]]
        hdrs = [{"name": "Authorization", "value": f"Bearer {u['token']}"},
                {"name": "Accept", "value": "application/json"}]
        out[n] = har(base, paths, hdrs)
    cfg = {"identities": {"B": {"Authorization": f"Bearer {users['B']['token']}"}, "anon": {}}}
    return out, cfg


if __name__ == "__main__":
    target, out_dir = sys.argv[1], sys.argv[2]
    hars, cfg = {"juiceshop": juiceshop, "vampi": vampi}[target]()
    os.makedirs(out_dir, exist_ok=True)
    for n, h in hars.items():
        with open(os.path.join(out_dir, f"{n.lower()}.har"), "w", encoding="utf-8") as f:
            json.dump(h, f, indent=1)
    with open(os.path.join(out_dir, "config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
    print(f"{target}: wrote a.har, b.har, config.json to {out_dir}")
