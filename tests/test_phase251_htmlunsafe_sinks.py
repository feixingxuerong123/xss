# -*- coding: utf-8 -*-
"""The 2024 native HTML-parsing sinks must be visible to both DOM channels.

Why this exists -- measured on a third-party lab (XSSMaze v0.3.0, whose own
`/beacon` oracle settles execution rather than arguing from served HTML):
`htmlunsafe/level1` (`location.hash` -> `Element.setHTMLUnsafe`),
`level2` (`location.search` -> `Element.setHTMLUnsafe`) and
`level5` (`-> ShadowRoot.setHTMLUnsafe`) were scored FALSE NEGATIVES because no
table in this repository names those sinks at all.

This file also CORRECTS `tests/test_phase197_dom_sinks.py`, whose docstring
records "document.parseHTMLUnsafe(attacker) + append -> does NOT execute".
That measurement never touched the API at all -- the probe page had TWO
construction errors, both found by measuring here in real Chromium:

    el.append(...document.parseHTMLUnsafe(v))

1. `parseHTMLUnsafe` is STATIC on Document (measured:
   `typeof Document.parseHTMLUnsafe === 'function'`, while
   `document.parseHTMLUnsafe` is `undefined`), so this call threw
   "not a function" before parsing anything; and
2. even with the right receiver, spreading a Document is a TypeError -- a
   Document is not iterable.

The shape real code uses, and the shape the lab ships at `htmlunsafe/level4`
(`Document.parseHTMLUnsafe(q)` then `append(...d.body.childNodes)`), DOES
execute -- the lab's own `/beacon` oracle records it.  Both shapes are pinned
below: the iterable one as a hit, the broken one as delivery WITHOUT execution,
so the correction cannot silently over-correct into "the name alone proves XSS".
"""
from __future__ import annotations

import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from xssentinel.core import dom, dom_engine  # noqa: E402

_MARKER = "xssentinel_htmlunsafe_probe"


# ---------------------------------------------------------------------------
# static channel: the sink name must pair with an addressable source
# ---------------------------------------------------------------------------
def _sinks_of(code: str) -> list:
    return [f.get("sink", "") for f in dom.analyze(code)]


def test_static_channel_sees_element_sethtmlunsafe():
    code = ("var v = new URLSearchParams(location.search).get('q');"
            "document.getElementById('t').setHTMLUnsafe(v);")
    assert any("setHTMLUnsafe" in s for s in _sinks_of(code)), (
        "Element.setHTMLUnsafe parses unsanitized HTML; the static channel "
        "pairs source with sink and must name it -- got " + str(_sinks_of(code)))


def test_static_channel_sees_parsehtmlunsafe_spread_into_append():
    code = ("var v = decodeURIComponent(location.hash.slice(1));"
            "var d = Document.parseHTMLUnsafe(v);"
            "document.getElementById('t').append(...d.body.childNodes);")
    assert any("parseHTMLUnsafe" in s for s in _sinks_of(code)), (
        "Document.parseHTMLUnsafe is the detached-document twin of the same "
        "sink family -- got " + str(_sinks_of(code)))


# ---------------------------------------------------------------------------
# browser channel: the sinks must be instrumented, on Element AND ShadowRoot
# ---------------------------------------------------------------------------
def test_init_script_instruments_the_native_sinks():
    js = dom_engine._init_script(_MARKER)
    for needle, label in (("Element.prototype.setHTMLUnsafe", "Element"),
                          ("ShadowRoot.prototype.setHTMLUnsafe", "ShadowRoot"),
                          ("Document.parseHTMLUnsafe", "Document (static)")):
        assert needle in js, "%s sink is not hooked" % label
    for hit in ("hit('Element.setHTMLUnsafe'", "hit('ShadowRoot.setHTMLUnsafe'",
                "hit('Document.parseHTMLUnsafe'"):
        assert hit in js, "the hook records no hit: " + hit


# ---------------------------------------------------------------------------
# end to end in a real browser -- and the guard against the opposite claim
# ---------------------------------------------------------------------------
_HAS_PW = dom_engine.DynamicDomAnalyzer.available()

_PAGES = {
    # the lab's level2 shape: query -> Element.setHTMLUnsafe
    "element": ("<div id=t></div><script>var v=new URLSearchParams(location.search)"
                ".get('q')||'';document.getElementById('t').setHTMLUnsafe(v);</script>"),
    # the lab's level5 shape: query -> ShadowRoot.setHTMLUnsafe
    "shadow": ("<div id=h></div><script>var v=new URLSearchParams(location.search)"
               ".get('q')||'';h=document.getElementById('h').attachShadow({mode:'open'});"
               "h.setHTMLUnsafe(v);</script>"),
    # the lab's level4 shape: spread the parsed DOCUMENT's children -- executes
    "children": ("<div id=t></div><script>var v=new URLSearchParams(location.search)"
                 ".get('q')||'';var d=Document.parseHTMLUnsafe(v);"
                 "document.getElementById('t').append(...d.body.childNodes);</script>"),
    # the 197 probe's shape: spread a Document -- throws, executes NOTHING.
    # The marker still reaches the sink, so this must land as delivery only.
    "broken": ("<div id=t></div><script>var v=new URLSearchParams(location.search)"
               ".get('q')||'';document.getElementById('t')"
               ".append(...Document.parseHTMLUnsafe(v));</script>"),
}


class _Handler(BaseHTTPRequestHandler):
    page = "element"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = ("<html><body>%s</body></html>" % _PAGES[self.page]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _analyze(page: str):
    from tests.conftest import loopback_healthy
    if not loopback_healthy():
        pytest.skip("loopback degraded mid-session")
    _Handler.page = page
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        url = "http://127.0.0.1:%d/?q=%%3Cimg%%20src%%3Dx%%20onerror%%3D{%s}%%3E" % (port, _MARKER)
        return dom_engine.DynamicDomAnalyzer(timeout=20).analyze(url, marker=_MARKER)
    finally:
        srv.shutdown()
        srv.server_close()


def _executed_sinks(hits) -> list:
    return [str(h.get("sink")) for h in hits if isinstance(h, dict) and h.get("executed")]


def _all_sinks(hits) -> list:
    return [str(h.get("sink")) for h in hits if isinstance(h, dict)]


@pytest.mark.skipif(not _HAS_PW, reason="playwright/chromium not available")
def test_element_sethtmlunsafe_executes_in_real_browser():
    hits = _analyze("element")
    assert any("setHTMLUnsafe" in s for s in _all_sinks(hits)), hits
    assert any("setHTMLUnsafe" in s for s in _executed_sinks(hits)), (
        "the page's own dialog must promote this to the execution tier")


@pytest.mark.skipif(not _HAS_PW, reason="playwright/chromium not available")
def test_shadowroot_sethtmlunsafe_executes_in_real_browser():
    hits = _analyze("shadow")
    assert any("ShadowRoot" in s for s in _executed_sinks(hits)), hits


@pytest.mark.skipif(not _HAS_PW, reason="playwright/chromium not available")
def test_parsed_document_children_execute():
    hits = _analyze("children")
    assert any("parseHTMLUnsafe" in s for s in _executed_sinks(hits)), hits


@pytest.mark.skipif(not _HAS_PW, reason="playwright/chromium not available")
def test_spreading_a_document_is_delivery_not_execution():
    """The 197 lesson, kept as a guard: a name reaching a sink is not execution.

    This page throws a TypeError (a Document is not iterable) and runs nothing,
    so the engine must not claim the execution tier here even though the
    marker did reach `parseHTMLUnsafe`.  Dropping this case would let the
    correction flip into the opposite error.

    The delivery half of the assertion is load-bearing: without it this test
    passes vacuously when the sink is not instrumented at all (no hits, hence
    no executed hits) -- which is exactly how it behaved before the fix.
    """
    hits = _analyze("broken")
    assert any("parseHTMLUnsafe" in s for s in _all_sinks(hits)), (
        "the marker does reach the sink as an argument; a run with no hit at "
        "all means the channel is blind, which is not the same claim")
    assert _executed_sinks(hits) == [], (
        "append(...document) executes nothing; reporting it as executed is the "
        "over-correction of the 197 mistake")
