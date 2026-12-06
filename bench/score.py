"""Score AuthzDiff and two rule emulations against ground-truth labels.

Usage:
  python bench/score.py --authzdiff authzdiff.py juiceshop=bench/out/juiceshop vampi=bench/out/vampi

Each <name>=<dir> needs <dir>/a.har and <dir>/config.json (from bench/setup.py) and
bench/labels/<name>.json. The unit is (request, identity); positive = verdict in FINDINGS.

Fairness: the target is hit once. AuthzDiff's default run goes live and every response is
recorded; the --no-learn run and the rule emulations read the same recorded responses.
"""
import argparse
import importlib.util
import json
import os
import re
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))


def load_module(path):
    spec = importlib.util.spec_from_file_location("authzdiff_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def autorize(base, other):
    """Autorize checkBypass() with no enforcement detectors (its default): different status ->
    Enforced!; same status and identical body -> Bypassed!; else Is enforced???"""
    if base[0] != other[0]:
        return "Enforced!"
    if base[1] == other[1]:
        return "Bypassed!"
    return "Is enforced???"


def auth_analyzer(base, other):
    """Auth Analyzer README: SAME = same status, identical body; SIMILAR = same status, body
    length within +-5%; DIFFERENT otherwise."""
    if base[0] != other[0]:
        return "DIFFERENT"
    if base[1] == other[1]:
        return "SAME"
    la, lo = len(base[1].encode()), len(other[1].encode())
    return "SIMILAR" if abs(la - lo) <= 0.05 * la else "DIFFERENT"


# approach name -> verdicts counted as positive
APPROACHES = {
    "AuthzDiff default": None,  # filled with mod.FINDINGS
    "AuthzDiff --no-learn": None,
    "AuthzDiff --peer B": None,
    "Autorize rule": {"Bypassed!"},
    "Autorize rule (??? = positive)": {"Bypassed!", "Is enforced???"},
    "Auth Analyzer rule": {"SAME", "SIMILAR"},
}


def metrics(pairs):
    """pairs: iterable of (truth, predicted) booleans -> counts, precision, recall, F1.
    Precision is None when nothing was predicted positive, recall None with no true positives."""
    tp = fp = fn = tn = 0
    for truth, pred in pairs:
        tp += truth and pred
        fp += pred and not truth
        fn += truth and not pred
        tn += not truth and not pred
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": p, "recall": r, "f1": f1}


def label_for(labels, url, identity):
    s = urlsplit(url)
    target = s.path + ("?" + s.query if s.query else "")
    hits = [l for l in labels if l["identity"] in ("*", identity) and re.fullmatch(l["pattern"], target)]
    if len(hits) != 1:
        sys.exit(f"{len(hits)} labels match {target} as {identity}; need exactly one")
    return hits[0]["vulnerable"]


def score_target(mod, name, run_dir, threshold):
    with open(os.path.join(run_dir, "config.json"), encoding="utf-8") as f:
        config = json.load(f)
    with open(os.path.join(HERE, "labels", f"{name}.json"), encoding="utf-8") as f:
        labels = json.load(f)["labels"]
    har = os.path.join(run_dir, "a.har")
    with open(har, encoding="utf-8") as f:
        scope = urlsplit(json.load(f)["log"]["entries"][0]["request"]["url"]).hostname
    reqs = mod.load_requests(har, scope)

    record, real_send = {}, mod.send

    def key(method, url, headers, body):
        return json.dumps([method, url, sorted(headers.items()), body])

    def recording(opener, method, url, headers, body, *a, **kw):
        resp = real_send(opener, method, url, headers, body, *a, **kw)
        record.setdefault(key(method, url, headers, body), []).append(resp)
        return resp

    def replaying(opener, method, url, headers, body, *a, **kw):
        k = key(method, url, headers, body)
        return record[k][0] if k in record else recording(opener, method, url, headers, body, *a, **kw)

    opener = mod.make_opener()
    runs = {}
    try:
        mod.send = recording
        runs["AuthzDiff default"] = mod.run(reqs, config, opener, delay=0, threshold=threshold)
        mod.send = replaying
        runs["AuthzDiff --no-learn"] = mod.run(reqs, config, opener, delay=0, threshold=threshold,
                                               learn=False)
        # B's own HAR: verdicts on A's rows only (swap rows come after them and have no labels)
        peers = {"B": mod.load_requests(os.path.join(run_dir, "b.har"), scope)}
        runs["AuthzDiff --peer B"] = mod.run(reqs, config, opener, delay=0, threshold=threshold,
                                             peers=peers)[:len(reqs)]
    finally:
        mod.send = real_send

    strip = config.get("strip", mod.DEFAULT_STRIP)
    extra = config.get("extra_headers", {})
    rows = []
    for i, r in enumerate(reqs):
        base_h = {**r["headers"], **extra}
        base = replaying(opener, r["method"], r["url"], base_h, r["body"])
        for ident, creds in config["identities"].items():
            other = replaying(opener, r["method"], r["url"], mod.swap_identity(base_h, strip, creds),
                              r["body"])
            v = {n: runs[n][i]["results"][ident]["verdict"] for n in runs}
            v["Autorize rule"] = v["Autorize rule (??? = positive)"] = autorize(base, other)
            v["Auth Analyzer rule"] = auth_analyzer(base, other)
            rows.append({"target": name, "url": r["url"], "identity": ident,
                         "status": f"{base[0]}/{other[0]}",
                         "truth": label_for(labels, r["url"], ident), "verdicts": v})
    return rows


def positive(approach, verdict, findings):
    return verdict in (APPROACHES[approach] or findings)


def fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def report(rows, findings):
    out = ["| Target | Approach | TP | FP | FN | TN | Precision | Recall | F1 |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for tgt in sorted({r["target"] for r in rows}) + ["overall"]:
        sub = [r for r in rows if tgt in ("overall", r["target"])]
        for a in APPROACHES:
            m = metrics((r["truth"], positive(a, r["verdicts"][a], findings)) for r in sub)
            out.append(f"| {tgt} | {a} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | "
                       f"{fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['f1'])} |")
    names = list(APPROACHES)
    out += ["", "Per row (FP/FN marks a wrong call; status = A/identity):", "",
            "| Target | Request | Identity | Status | Truth | " + " | ".join(names) + " |",
            "| --- | --- | --- | --- | --- | " + " | ".join("---" for _ in names) + " |"]
    for r in rows:
        cells = []
        for a in names:
            pred = positive(a, r["verdicts"][a], findings)
            mark = "" if pred == r["truth"] else (" **FP**" if pred else " **FN**")
            cells.append(r["verdicts"][a] + mark)
        s = urlsplit(r["url"])
        out.append(f"| {r['target']} | `{s.path}` | {r['identity']} | {r['status']} | "
                   f"{'vuln' if r['truth'] else 'ok'} | " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--authzdiff", required=True, help="path to the authzdiff.py under test")
    p.add_argument("--threshold", type=float, default=0.9)
    p.add_argument("-o", "--out", help="write the Markdown here instead of stdout")
    p.add_argument("targets", nargs="+", help="name=run_dir, e.g. juiceshop=bench/out/juiceshop")
    a = p.parse_args(argv)
    mod = load_module(a.authzdiff)
    rows = []
    for t in a.targets:
        name, run_dir = t.split("=", 1)
        rows += score_target(mod, name, run_dir, a.threshold)
    md = report(rows, mod.FINDINGS)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(md)
    else:
        sys.stdout.write(md)


if __name__ == "__main__":
    main()
