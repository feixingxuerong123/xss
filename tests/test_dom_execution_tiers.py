# -*- coding: utf-8 -*-
"""Phase 226: dom_dynamic's execution tier is MEASURED, not hardcoded.

The defect this locks down (range6/GATE_STATUS.md, measured): the
instrumentation fired its own ``alert(MARKER)`` on every sink hit, and
both wrappers hardcoded ``confirmed: True / outcome: fired`` -- so a
sanitized page where the marker arrived as inert text was reported as
"DOM XSS CONFIRMED ... (marker executed)".  The "hard proof" was the
instrument proving its own observation.

The new contract, in two tiers:

  * Tier-1 (browser-executed, high): a dialog carrying the numeric carrier
    token was observed -- the PAGE's own handler ran attacker-shaped
    input.  The engine earns it by replaying the hit's channel with
    executable carriers (html/js/url shapes).
  * Tier-2 (browser-refuted, low): the marker reached the sink but no
    dialog was observed for any carrier.  Delivery evidence only.

What is pinned here:

  * the instrumentation no longer fires dialogs of its own;
  * the carrier token is quote-free decimal (the range4 lesson: a
    single-quote carrier dies inside ``{q: '{value}'}'``) and stable;
  * live end-to-end: an unfiltered page earns Tier-1 (high, executed),
    a text-channel page earns Tier-2 (low, not executed);
  * the wrapper grades by the tier (stub-driven, mirrors the async_deep
    contract test) -- and a dict WITHOUT the ``executed`` key grades
    conservatively as delivery-only.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from xssentinel.core import dom_engine  # noqa: E402
from tests.conftest import loopback_healthy  # noqa: E402

MARKER = "xssentinel_dom_t260abc1"


def _dom_available() -> bool:
    return dom_engine.DynamicDomAnalyzer.available()


needs_browser = pytest.mark.skipif(
    not _dom_available(), reason="playwright not installed")


# ---------------------------------------------------------------------------
# unit contracts
# ---------------------------------------------------------------------------

def test_hook_no_longer_fires_its_own_dialog():
    """The self-certifying alert is gone: execution must come from the
    page, not from the instrumentation proving its own observation."""
    js = dom_engine._init_script("MARKER")
    assert "alert(MARKER)" not in js


def test_carrier_token_is_quote_free_and_stable():
    tok = dom_engine._carrier_token(MARKER)
    assert tok == dom_engine._carrier_token(MARKER)      # deterministic
    assert tok.isdigit() and len(tok) == 10
    assert not tok.startswith("0")                       # alert(0123) is
                                                         # legacy-octal
    assert tok != dom_engine._carrier_token("other_marker")
    # No quote/space/'<' anywhere: the form must survive interpolation into
    # the string/attribute contexts real apps use (range4's single-quoted
    # JS config line is the measured case).
    by_name = {}
    for _name, tpl in dom_engine._CARRIER_SHAPES:
        carrier = tpl % int(tok)
        by_name[_name] = carrier
        assert "'" not in carrier and '"' not in carrier
        assert tok in carrier
    assert by_name["html"].startswith("<")               # markup for HTML sinks
    assert by_name["url"].startswith("javascript:")      # scheme for URL sinks


def test_wrappers_report_the_measured_tier():
    """A dict without ``executed`` grades as delivery-only (conservative),
    one with it grades as browser-executed -- through the SHARED grading
    function, so sync and async cannot drift (Phase 217)."""
    from xssentinel.core.findings import _grade_evidence
    h_exec = {"available": True, "confirmed": True, "outcome": "fired",
              "detail": "the page's own handler fired alert(marker)"}
    cls, conf, _det = _grade_evidence(h_exec, "high", "d")
    assert cls == "browser-executed" and conf == "high"
    h_del = {"available": True, "confirmed": False, "outcome": "not-fired",
             "detail": "carriers delivered to the channel; no dialog "
                       "observed"}
    cls2, conf2, det2 = _grade_evidence(h_del, "high", "d")
    assert cls2 == "browser-refuted" and conf2 == "low"
    assert "not proof of absence" in det2


# ---------------------------------------------------------------------------
# live pages: the tier is what the browser says
# ---------------------------------------------------------------------------

_PAGES = {
    # Unfiltered query channel: the html carrier must execute.
    "/open": """<div id="o"></div><script>
        var q = new URLSearchParams(location.search).get('q') || '';
        document.getElementById('o').innerHTML = q;</script>""",
    # Text channel: angle brackets stripped, marker survives as text --
    # delivery happens, execution CANNOT.  (Measured as the exact shape
    # range6's DOMPurify twin produced: reached + inert.)
    "/text": """<div id="o"></div><script>
        var q = new URLSearchParams(location.search).get('q') || '';
        document.getElementById('o').innerHTML = q.replace(/[<>]/g, '');</script>""",
    # JS channel: eval of a query param -- the js carrier must execute.
    "/eval": """<script>var p = new URLSearchParams(location.search);
        var v = p.get('x'); if (v) { eval(v); }</script>""",
}


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = ("<!doctype html><html><body>" +
                _PAGES.get(path, "") + "</body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def lab():
    if not loopback_healthy():
        pytest.skip("loopback degraded")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _analyze(url):
    engine = dom_engine.DynamicDomAnalyzer(timeout=10)
    return engine.analyze(url)


@needs_browser
def test_open_channel_earns_the_executed_tier(lab):
    findings = _analyze(f"{lab}/open?q=xssentinel")
    assert findings, "no sink hit on an unfiltered innerHTML page"
    assert all(f["executed"] for f in findings), findings
    assert any(f.get("carrier") == "html" for f in findings), findings
    assert all("fired alert(marker)" in f["detail"] for f in findings)


@needs_browser
def test_eval_channel_earns_the_executed_tier_via_the_js_carrier(lab):
    findings = _analyze(f"{lab}/eval?x=xssentinel")
    assert findings, "no sink hit on an eval page"
    assert all(f["executed"] for f in findings), findings
    assert any(f.get("carrier") == "js" for f in findings), findings


@needs_browser
def test_text_channel_is_delivery_only(lab):
    """The measured FP that started this phase: the marker reaches the
    sink as text.  No dialog can fire, so the tier must be delivery-only
    -- previously this exact shape claimed 'marker executed' at high."""
    findings = _analyze(f"{lab}/text?q=xssentinel")
    assert findings, "the marker should still be DELIVERED (hit recorded)"
    assert all(not f["executed"] for f in findings), findings
    assert all(f.get("carrier") == "" for f in findings)
    assert all("no execution was observed" in f["detail"] for f in findings)
