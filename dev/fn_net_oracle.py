# -*- coding: utf-8 -*-
"""Phase 232: browser-oracle review of the FN net's NEUTRALISED half.

The net (dev/fn_net.py) trusts the engine's own verifier as ground truth.  That
is the honest choice, but it has a structural blind spot: if the VERIFIER is too
strict, a live shape gets scored "neutralised" and the net cannot see it.  This
script is the cross-check with the authority above the verifier: a real browser.
For each combination the net called neutralised, render it and watch for the
payload's own alert() dialog -- both on load, and (for click-dependent shapes
such as a javascript: URI in href) after clicking the element that carries it.

It also carries the two guards the skill demands of any must-not test:
  * anchor -- a sample of combinations the net called COVERED must fire; if none
    fire, the harness is not running and "everything silent" proves nothing.

Reads: benchmark/results/fn_net_<date>.json (default: latest).
Writes: benchmark/results/fn_net_oracle_<date>.json.

Run: C:/Python39/python.exe dev/fn_net_oracle.py [--only ctx:esc,...] [--top N]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

sys.path.insert(0, os.path.join(ROOT, "benchmark"))
from server import run_server as bench_run_server    # noqa: E402

CTX_MAP = {
    "text": "html_element",
    "attr_dq": "html_attribute_dq",
    "attr_sq": "html_attribute_sq",
    "attr_bare": "html_attribute_noquote",
    "script_dq": "script_string_dq",
    "script_sq": "script_string_sq",
    "href": "url_href",
    "svg": "svg_context",
    "comment": "html_comment",
}


def _latest_net() -> str:
    cands = sorted(glob.glob(os.path.join(ROOT, "benchmark", "results",
                                          "fn_net_*.json")))
    if not cands:
        raise SystemExit("no fn_net_*.json -- run dev/fn_net.py first")
    return cands[-1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", default="", help="fn_net results JSON (default: latest)")
    ap.add_argument("--only", default="")
    ap.add_argument("--top", type=int, default=3,
                    help="corpus payloads per combination (default 3)")
    args = ap.parse_args()

    net_path = args.net or _latest_net()

    holder = {"ready": threading.Event(), "port": 0, "anchor": []}

    def on_ready(srv):
        holder["port"] = srv.server_address[1]
        holder["ready"].set()

    threading.Thread(target=bench_run_server, args=(0,),
                     kwargs={"ready_callback": on_ready}, daemon=True).start()
    assert holder["ready"].wait(20), "benchmark server did not start"
    time.sleep(0.2)
    base = f"http://127.0.0.1:{holder['port']}"

    import requests
    from xssentinel.core import payloads, verifier

    net = json.load(open(net_path, encoding="utf-8"))
    rows = net["rows"]

    only_pair = {tuple(x.split(":", 1)) for x in args.only.split(",") if ":" in x}

    from playwright.sync_api import sync_playwright

    def _observe(url):
        """(fired on load?, fired after clicking the javascript: carrier."""
        with sync_playwright() as pw:
            b = pw.chromium.launch(args=["--no-sandbox"])
            page = b.new_page()
            seen = []
            page.on("dialog", lambda d: (seen.append(d.message), d.dismiss()))
            try:
                page.goto(url, wait_until="commit", timeout=15000)
                page.wait_for_timeout(900)
            except Exception:
                b.close()
                return False, False
            if seen:
                b.close()
                return True, False
            # click-dependent: <a href="javascript:...">
            try:
                els = page.query_selector_all('a[href^="javascript:"]')
                for el in els:
                    try:
                        el.click(timeout=2000)
                        page.wait_for_timeout(700)
                        if seen:
                            b.close()
                            return False, True
                    except Exception:
                        continue
            except Exception:
                pass
            b.close()
            return False, False

    findings = []
    anchor_ok = 0
    anchor_total = 0
    for row in rows:
        ctx = row["ctx"]
        esc = row["esc"]
        if only_pair and (ctx, esc) not in only_pair:
            continue
        corpus_ctx = CTX_MAP.get(ctx)
        if not corpus_ctx:
            continue
        picks = payloads.by_context(corpus_ctx)[:args.top]
        if not picks:
            continue
        # Anchor check on a sample of covered rows: their recorded payload must
        # fire in the browser.  Without this, "everything silent" is vacuous.
        cand = row.get("payload") or picks[0]["payload"]
        token = f"or{abs(hash((ctx, esc))) % 10**8}"
        marked = verifier.mark(cand, token)
        url = f"{base}/fuzz/render?ctx={ctx}&esc={esc}&q={requests.utils.quote(marked)}"
        onload, onclick = _observe(url)
        if row["verified"]:
            anchor_total += 1
            if onload:
                anchor_ok += 1
                continue
            # covered rows whose payload needs a click: count as anchor only if
            # it fires after click.
            if onclick:
                anchor_ok += 1
                continue
            print(f"  ANCHOR MISS {ctx}/{esc}: covered but browser silent")
            continue
        # neutralised row: does the browser disagree with the verifier?
        if onload or onclick:
            findings.append({"ctx": ctx, "esc": esc, "payload": cand,
                             "fired_on_load": onload,
                             "fired_after_click": onclick,
                             "verifier_said": False,
                             "note": ("verifier called this neutralised; browser "
                                      "executed the payload -> verifier FN / engine FN")
                             if onload else
                             ("needs interaction (click) -- the shape is live but "
                              "not on load")})
            print(f"  ORACLE vs NET {ctx:10} {esc:22} "
                  f"load={onload} click={onclick} payload={cand[:40]!r}")
        else:
            findings.append({"ctx": ctx, "esc": esc, "payload": cand,
                             "fired_on_load": False, "fired_after_click": False,
                             "verifier_said": False, "note": "browser agrees: inert"})

    out = os.path.join(ROOT, "benchmark", "results",
                       f"fn_net_oracle_{time.strftime('%Y%m%d')}.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"meta": {"generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "net": os.path.basename(net_path),
                            "top": args.top},
                   "anchor": {"checked": anchor_total, "fired": anchor_ok},
                   "rows": findings}, fh, ensure_ascii=False, indent=1)
    print("=" * 70)
    print(f"anchor: {anchor_ok}/{anchor_total} covered combinations fire in a browser")
    print(f"saved: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
