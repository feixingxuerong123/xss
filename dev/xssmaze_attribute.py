#!/usr/bin/env python
"""Attribute an XSSMaze scorecard: WHICH endpoints became FPs and FNs, what the lab
itself says about each one, and what our engine actually reported there.

The official runner gives the numbers; this turns them into a work list.  Every
claim about an endpoint comes from the target's own /map/json metadata and
/solutions.json answer key -- never from our reading of the served HTML.

  python dev/xssmaze_attribute.py dev/_maze_client_score.json            # tables
  python dev/xssmaze_attribute.py dev/_maze_client_score.json --rescan   # + re-run our engine
"""
import argparse
import json
import subprocess
import sys

import requests

HERE = __file__.rsplit("\\", 1)[0].rsplit("/", 1)[0]


def _name_to_ep(base):
    """Every endpoint in the catalog, keyed by its answer-key name."""
    data = requests.get(base.rstrip("/") + "/map/json", timeout=30).json()
    eps = data["endpoints"] if isinstance(data, dict) else data
    return {ep["name"]: ep for ep in eps}


def _solutions(base):
    try:
        return requests.get(base.rstrip("/") + "/solutions.json", timeout=30).json()
    except Exception:
        return {}


def _entry(report, scanner):
    for s in report["scanners"]:
        if s["name"] == scanner and not s.get("skipped"):
            return s
    sys.exit("scanner %r not found (or skipped) in %s" % (scanner, report.get("target")))


def _row(ep, extra=""):
    v = ep.get("vuln", {})
    note = (v.get("note") or "")[:70]
    return "  - %-26s %-34s class=%-18s reach=%-7s delivery=%s%s" % (
        ep["name"], ep["url"], v.get("class"), v.get("reach"),
        ",".join(v.get("delivery") or []) or "-", (" | " + extra) if extra else ("" if not note else " | " + note))


def _rescan(base, urls, extra_args):
    """Run the product on these endpoints and print what it actually reports."""
    for url in urls:
        full = base.rstrip("/") + url
        cmd = [sys.executable, HERE + "/xssmaze_scan.py", full] + extra_args
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 encoding="utf-8", errors="replace", timeout=400)
        except subprocess.TimeoutExpired:
            print("  !! timeout", full)
            continue
        line = (out.stdout or "").strip().splitlines()
        if not line:
            print("  !! no output from wrapper", full, out.stderr[-160:] if out.stderr else "")
            continue
        d = json.loads(line[-1])
        f = d.get("findings") or []
        print("  %-38s -> %d finding(s): %s" % (url, len(f),
              ", ".join("%s/%s/%s" % (x.get("type"), x.get("severity"),
                                      x.get("evidence_class")) for x in f[:6]) or "-"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("score_json")
    ap.add_argument("--scanner", default="XSSentinel")
    ap.add_argument("--rescan", action="store_true",
                    help="re-run our engine on the flagged controls (slow, network)")
    ap.add_argument("--rescan-missed", action="store_true",
                    help="re-run our engine on the missed endpoints")
    ap.add_argument("--headless", action="store_true", help="pass --headless to the rescan")
    args = ap.parse_args()

    report = json.load(open(args.score_json, encoding="utf-8"))
    base = report["target"]
    entry = _entry(report, args.scanner)
    by_name = _name_to_ep(base)
    sol = _solutions(base)

    print("target=%s mode=%s  population=%d  TP=%d FN=%d FP=%d (controls=%d unmatched=%d)  P=%.3f R=%.3f F1=%.3f"
          % (base, report["reach_mode"], entry["population"], entry["true_positives"],
             entry["false_negatives"], entry["false_positives"],
             entry["false_positives_on_controls"], entry["false_positives_unmatched"],
             entry["precision"], entry["recall"], entry["f1"]))

    print("\n== FP on controls (lab: reporting nothing here is correct) ==")
    for name in entry.get("detected_controls", []):
        ep = by_name.get(name)
        if ep:
            print(_row(ep))
        else:
            print("  -", name, "(not in catalog)")

    if entry.get("detected_non_mazes"):
        print("\n== FP on paths that are not registered mazes ==")
        for p in entry["detected_non_mazes"]:
            print("  -", p)

    print("\n== FN (scored endpoints with no detection) ==")
    for name in entry.get("missed", []):
        ep = by_name.get(name)
        if not ep:
            print("  -", name, "(not in catalog)")
            continue
        s = sol.get(name) or {}
        print(_row(ep, extra=("answer: " + str(s.get("payload"))[:40]) if s.get("payload") else ""))

    if entry.get("unscored_hits"):
        print("\n== unscored hits (real bugs outside this mode's population) ==")
        for name in entry["unscored_hits"]:
            ep = by_name.get(name)
            print(_row(ep) if ep else "  - " + name)

    extra = ["--headless"] if args.headless else []
    if args.rescan:
        print("\n== rescan of flagged controls ==")
        urls = [by_name[n]["url"] for n in entry.get("detected_controls", []) if n in by_name]
        _rescan(base, urls, extra)
    if args.rescan_missed:
        print("\n== rescan of missed endpoints ==")
        urls = [by_name[n]["url"] for n in entry.get("missed", []) if n in by_name]
        _rescan(base, urls, extra)


if __name__ == "__main__":
    main()
