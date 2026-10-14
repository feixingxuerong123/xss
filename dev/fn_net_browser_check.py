# -*- coding: utf-8 -*-
"""Phase 235: browser cross-check of the FN net's verifier verdicts.

Phase 231's net (dev/fn_net.py) used the ENGINE'S OWN verifier as ground
truth: 61 of 99 (context x escaping) combinations were confirmed live,
38 refused as neutralised.  A stalled parallel session started cross-
checking those verdicts against a REAL browser (dev/fn_net_oracle.py,
6 of the 38 refusals -- all "browser agrees: inert") and then stopped.

This script finishes that measurement INDEPENDENTLY (own file, nothing of
the stalled WIP is touched) and covers BOTH halves, the important one
being the refusals' mirror:

  * verified=true  (61) -> the browser MUST fire a dialog.  If any of
    these does not fire, the verifier is OVER-CLAIMING, which would put
    the whole two-tier semantics (Phase 226) on sand.
  * verified=false (38) -> the browser MUST stay silent.  If any fires,
    the verifier UNDER-claims (a Tier-2 that should have been Tier-1).

Method per row: render /fuzz/render?ctx=&esc=&q=<marked payload> (the same
Phase 129 harness endpoint), open it in Playwright Chromium with a dialog
listener, record firing on load and after a body click (interaction-event
payloads), then compare with the net's `verified` field.

Run:  C:/Python39/python.exe dev/fn_net_browser_check.py
      writes benchmark/results/fn_net_browser_check_<date>.json
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "benchmark"))

NET = os.path.join(ROOT, "benchmark", "results", "fn_net_20261014.json")


def main() -> int:
    import requests
    from playwright.sync_api import sync_playwright

    from xssentinel.core import verifier
    from server import run_server as bench_run_server

    net = json.load(open(NET, encoding="utf-8"))
    rows = net["rows"]
    print(f"net rows: {len(rows)} "
          f"(verified={sum(1 for r in rows if r['verified'])}, "
          f"refused={sum(1 for r in rows if not r['verified'])})")

    # Neutralised rows carry payload=None (the verifier refused EVERY corpus
    # shape for that combination).  The browser check still applies: render
    # the combination with the context's first corpus payload (the escaping
    # neutralises it) -- the browser must stay silent.  Same mapping as
    # dev/fn_net.py, taken from the code not guessed.
    from xssentinel.core import payloads
    CTX_MAP = {
        "text": "html_element", "attr_dq": "html_attribute_dq",
        "attr_sq": "html_attribute_sq", "attr_bare": "html_attribute_noquote",
        "script_dq": "script_string_dq", "script_sq": "script_string_sq",
        "href": "url_href", "svg": "svg_context", "comment": "html_comment",
    }

    def _payload_for(row):
        if isinstance(row.get("payload"), str):
            return row["payload"]
        corpus = payloads.by_context(CTX_MAP[row["ctx"]])
        return corpus[0]["payload"] if corpus else None

    box, started = {}, threading.Event()
    threading.Thread(target=bench_run_server, args=(0,),
                     kwargs={"ready_callback":
                             lambda s: (box.__setitem__(
                                 "p", s.server_address[1]), started.set())},
                     daemon=True).start()
    assert started.wait(10), "benchmark server did not start"
    time.sleep(0.2)
    base = f"http://127.0.0.1:{box['p']}"

    agree = disagree = 0
    mismatches = []
    out_rows = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        for i, row in enumerate(rows):
            ctx, esc = row["ctx"], row["esc"]
            payload = _payload_for(row)
            if payload is None:
                print(f"  skip {row['ctx']}/{row['esc']} (no corpus shape)")
                continue
            token = f"bchk{i % 10**8}"
            marked = verifier.mark(payload, token)
            url = (f"{base}/fuzz/render?ctx={ctx}&esc={esc}"
                   f"&q={requests.utils.quote(marked)}")

            fired = []
            page = browser.new_page()
            # NOTE: Dialog.message is a PROPERTY in the python sync API,
            # not a method -- d.message() raises TypeError inside the
            # handler, which playwright then re-raises at page.close().
            page.on("dialog", lambda d: (fired.append(str(d.message)),
                                         d.dismiss()))
            try:
                page.goto(url, timeout=15000, wait_until="load")
                time.sleep(0.6)               # deferred sinks / setTimeout
                try:
                    page.click("body", timeout=1500)
                except Exception:
                    pass
                # interaction-event payloads (onmouseover/onfocus/...) need
                # their OWN gesture: hover and focus every input element.
                # Phase 233 of the net taught this the hard way in reverse:
                # a missing gesture reads as "verifier over-claims" when it
                # is really the CHECK that failed to trigger the event.
                for sel in ("input", "a", "div"):
                    try:
                        page.hover(sel, timeout=800)
                        page.focus(sel, timeout=800)
                    except Exception:
                        pass
                time.sleep(0.6)
            except Exception as e:
                fired.append(f"NAV-ERROR:{type(e).__name__}")
            finally:
                page.close()

            token_fired = any(token in m for m in fired)
            agree_flag = (token_fired == bool(row["verified"]))
            if agree_flag:
                agree += 1
            else:
                disagree += 1
                mismatches.append({"ctx": ctx, "esc": esc,
                                   "verified": row["verified"],
                                   "token_fired": token_fired,
                                   "dialogs": fired[:3],
                                   "payload": payload[:80]})
            out_rows.append({"ctx": ctx, "esc": esc,
                             "verified": row["verified"],
                             "browser_fired": token_fired,
                             "dialogs": fired[:3]})
            if i % 20 == 0:
                print(f"  ...{i}/{len(rows)}")

        browser.close()

    print("=" * 70)
    print(f"agree={agree} disagree={disagree} of {len(rows)}")
    if mismatches:
        print("MISMATCHES:")
        for m in mismatches:
            print(f"  {m['ctx']}/{m['esc']}: verified={m['verified']} "
                  f"browser_fired={m['token_fired']} {m['payload']!r}")

    stamp = time.strftime("%Y%m%d")
    out = os.path.join(ROOT, "benchmark", "results",
                       f"fn_net_browser_check_{stamp}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"meta": {"net": NET, "generated":
                            time.strftime("%Y-%m-%d %H:%M:%S")},
                   "agree": agree, "disagree": disagree,
                   "mismatches": mismatches, "rows": out_rows},
                  f, indent=2, ensure_ascii=False)
    print(f"written -> {out}")
    return 0 if disagree == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
