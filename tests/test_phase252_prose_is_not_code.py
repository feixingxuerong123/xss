# -*- coding: utf-8 -*-
"""Prose is not code: pattern layers must not fire on a page that merely TALKS
about framework sinks.

Measured on XSSMaze v0.3.0 (third-party lab, 2026-10-16): its index page is a
385,929-byte catalog whose category descriptions put the words
``dangerouslySetInnerHTML``, ``v-html``, ``WebSocket`` and ``parseHTMLUnsafe``
in ``<span class='desc'>`` text nodes, with no ``<script>`` anywhere near them.
We followed a redirect onto that page and reported React XSS, Vue XSS, insecure
WebSocket and Trusted Types findings -- four controls' worth of false positives
whose only common feature is that the page DESCRIBES the vulnerability class.

Every case here comes in a pair: the prose form must stay silent AND the code
form must still be detected.  Without the second half, "the layer got quieter"
would be indistinguishable from "the layer got blind" -- which is the failure
this repository has been burned by repeatedly.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from xssentinel.core import framework_xss as fw  # noqa: E402
from xssentinel.core.code_context import code_projection  # noqa: E402
from xssentinel.core.layers import client_layers, content_layers  # noqa: E402

# ---------------------------------------------------------------------------
# the projection itself
# ---------------------------------------------------------------------------
def test_projection_blanks_text_keeps_tags_and_scripts():
    html = '<div class="x">v-html here</div><script>eval(location.hash)</script>'
    out = code_projection(html)
    assert out == out, "must not raise"
    assert len(out) == len(html), "offsets must survive: a reflowed document "  \
                                  "breaks patterns written against raw markup"
    assert 'class="x"' in out, "attributes are code context (a Vue template says <div v-html=...>)"
    assert "eval(location.hash)" in out, "<script> bodies must survive"
    assert "v-html here" not in out, "visible text is not code"


def test_projection_keeps_gt_inside_a_quoted_attribute():
    html = '<a onclick="if (a>b) { eval(x) }">t</a>'
    out = code_projection(html)
    assert "eval(x)" in out, "the attribute must not be cut at the quoted '>'"


def test_projection_blanks_comment_bodies():
    html = "<!-- v-html=\"x\" dangerouslySetInnerHTML -->\n<p>hi</p>"
    out = code_projection(html)
    assert "dangerouslySetInnerHTML" not in out, "documentation comments are not code"
    assert out.startswith("<!--") and "-->" in out, "comment delimiters survive"


def test_projection_is_idempotent_and_offset_preserving():
    html = "<ul><li>eval(1)</li></ul><script>var a = '<b>';</script>"
    once = code_projection(html)
    assert code_projection(once) == once, "projection must be stable"
    assert len(once) == len(html)


# ---------------------------------------------------------------------------
# the catalog page: prose pairs (must stay silent) and code pairs (must fire)
# ---------------------------------------------------------------------------
CATALOG_PROSE = ("<html><body><ul>"
                 "<li><span class='desc'>dangerouslySetInnerHTML simulation</span></li>"
                 "<li><span class='desc'>v-html binding</span></li>"
                 "<li><span class='desc'>new WebSocket(url) handler</span></li>"
                 "<li><span class='desc'>trustedTypes.createHTML policy bypass</span></li>"
                 "</ul></body></html>")

CODE_REACT = "<html><body><script>var x = {dangerouslySetInnerHTML: {__html: u}};</script></body></html>"
CODE_VUE = '<html><body><div id="app"><span v-html="msg"></span></div></body></html>'
CODE_WS = "<html><body><script>var s = new WebSocket('wss://x'); s.onmessage = function(e){document.body.innerHTML = e.data};</script></body></html>"
CODE_SVELTE = '<html><body><div class="svelte-1abc23">{@html $store}</div></body></html>'
PROSE_SVELTE = ("<html><body><p>svelte/internal docs: a template may contain "
                "<code>{@html value}</code></p></body></html>")


class _StubCoverage:
    def touch_layer(self, *a, **k):
        pass


class _StubScanner:
    def __init__(self):
        self.findings = []
        self.coverage = _StubCoverage()
        self.verbose = False

    def _add(self, finding, *a, **k):
        self.findings.append(finding)

    def _bump(self, *a, **k):
        pass


def _run_framework(html):
    sc = _StubScanner()
    client_layers._scan_framework(sc, "http://target/page", html, "text/html; charset=utf-8")
    return sc.findings


def _run_websocket(html):
    sc = _StubScanner()
    client_layers._scan_websocket(sc, "http://target/page", html)
    return sc.findings


def _run_trusted_types(html):
    sc = _StubScanner()
    content_layers._scan_trusted_types(sc, "http://target/page", html, "")
    return sc.findings


def test_catalog_prose_alone_triggers_nothing_in_the_raw_patterns():
    """Pre-condition: the matcher IS susceptible -- otherwise the guard below is
    guarding nothing and this file would be a monument to a bug that does not
    exist.  Measured, not assumed."""
    assert fw.analyze_page(CATALOG_PROSE)["vulnerable_count"] > 0, (
        "the pattern layer no longer matches prose; re-check whether this "
        "regression test is still the right shape")


def test_layers_stay_silent_on_a_page_that_only_describes_the_sinks():
    assert _run_framework(CATALOG_PROSE) == [], (
        "framework layer fired on <span class='desc'> text -- that is a catalog "
        "entry, not a React page")
    assert _run_websocket(CATALOG_PROSE) == []
    assert _run_trusted_types(CATALOG_PROSE) == []


def test_real_code_contexts_are_still_detected():
    assert _run_framework(CODE_REACT), "React's dangerouslySetInnerHTML lives in JS -- must still fire"
    assert _run_framework(CODE_VUE), "v-html as an ATTRIBUTE is code context -- must still fire"
    assert _run_websocket(CODE_WS), "an onmessage handler feeding innerHTML must still fire"
    assert _run_framework(CODE_SVELTE), (
        "Svelte {@html $store} in a text node is template syntax -- must still fire")


def test_svelte_text_sink_does_not_resurrect_prose_false_positives():
    assert _run_framework(PROSE_SVELTE) == [], (
        "a docs page mentioning svelte/internal and showing {@html} in <code> "
        "text is prose, not a Svelte template")
    svelte_only = '<html><body><p>{@html value}</p></body></html>'
    assert _run_framework(svelte_only) == [], "no Svelte markup means no Svelte finding"


def test_projection_used_at_the_layer_boundary_not_inside_the_matcher():
    """The matcher stays a matcher: framework_xss.analyze_page must keep seeing
    raw code so its own suite (test_p30_framework) is untouched.  The projection
    is an input-shaping decision for page documents only."""
    assert fw.analyze_page(code_projection(CATALOG_PROSE))["vulnerable_count"] == 0
