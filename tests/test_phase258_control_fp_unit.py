# -*- coding: utf-8 -*-
"""Unit-level guards for the Phase 258 XSSMaze control-FP fixes.

Covers the four primitives the integration gate relies on:
  * csp: unsafe-eval alone is not an inline bypass; page_js_inert detection
  * document_kind: cross-document vs same-document redirect comparison
  * dom: <img id=...>.src is not an executable sink; iframe.src still is
  * websocket_xss: window message listeners are not WebSocket handlers
"""
from __future__ import annotations

from xssentinel.core import csp, document_kind, dom, websocket_xss


# --- csp -------------------------------------------------------------------

def test_unsafe_eval_without_inline_is_strict_and_not_bypassable():
    h = "script-src 'self' 'unsafe-eval'"
    assert csp.is_strict_inline(h) is True
    rep = csp.analyze(h)
    assert rep.bypassable is False
    assert not any(b.get("type") == "eval" for b in rep.bypasses)


def test_page_js_inert_requires_strict_inline_and_no_external_script():
    h = "default-src 'self'; script-src 'unsafe-eval'"
    inline_page = "<html><body><script>document.write(location.hash)</script></body></html>"
    external_page = ('<html><body><script src="/app.js"></script></body></html>')
    assert csp.page_js_inert(inline_page, csp_header=h) is True
    assert csp.page_js_inert(external_page, csp_header=h) is False
    assert csp.page_js_inert(
        external_page, csp_header="script-src 'self' 'unsafe-inline'") is False
    assert csp.page_js_inert(
        inline_page, csp_header="script-src 'nonce-abc123'") is False


def test_inline_scripts_blocked_reads_header_meta_and_all_enforcing_policies():
    html = ('<html><head><meta http-equiv="Content-Security-Policy" '
            'content="script-src \'self\'"></head><body></body></html>')
    assert csp.inline_scripts_blocked(html=html) is True
    # Report-Only never blocks.
    assert csp.inline_scripts_blocked(
        headers={"Content-Security-Policy-Report-Only": "script-src 'self'"},
        html="<html></html>") is False


# --- redirect document identity -------------------------------------------

def test_redirect_to_other_path_is_cross_document():
    assert document_kind.is_cross_document_redirect(
        "http://h/redirect/level1/?query=/", "http://h/") is True
    assert document_kind.is_cross_document_redirect(
        "http://h/login?next=/x", "http://h/login") is True
    assert document_kind.is_cross_document_redirect(
        "http://h/a", "http://other/a") is True


def test_same_document_normalisations_are_not_cross_document():
    assert document_kind.is_cross_document_redirect(
        "http://h/a", "http://h/a/") is False
    assert document_kind.is_cross_document_redirect(
        "http://h/a?x=1&y=2", "http://h/a?y=2&x=1") is False
    assert document_kind.is_cross_document_redirect(
        "http://h/a", "https://h/a") is False       # forced TLS upgrade
    assert document_kind.is_cross_document_redirect(
        "http://h/a", "http://h/a#frag") is False
    assert document_kind.is_cross_document_redirect("", "http://h/") is False


# --- DOM img.src vs iframe.src --------------------------------------------

def test_img_src_assignment_is_not_a_dom_sink():
    html = ("<img id='image'><script>"
            "const q = new URL(location.href).searchParams.get('query');"
            "document.getElementById('image').src = q</script>")
    assert not [r for r in dom.analyze(html, is_html=True)
                if r.get("type") == "dom_sink"], dom.analyze(html, is_html=True)


def test_iframe_src_assignment_remains_a_dom_sink():
    html = ("<iframe id='frame'></iframe><script>"
            "document.getElementById('frame').src = location.hash</script>")
    hits = [r for r in dom.analyze(html, is_html=True)
            if r.get("type") == "dom_sink" and ".src" in r.get("sink", "")]
    assert hits, "iframe.src=javascript: is executable and must stay a sink"


# --- WebSocket listener classification ------------------------------------

def test_window_message_listener_is_not_a_websocket_handler():
    html = ("<script>window.addEventListener('message', function(e) { "
            "document.body.innerHTML += e.data; });</script>")
    assert websocket_xss.find_websocket_handlers(html) == []
    assert websocket_xss.analyze_page(html)["vulnerable_count"] == 0
    usage = websocket_xss.detect_websocket_usage(html)
    assert usage["has_websocket"] is False
    assert usage["handler_count"] == 0


def test_ws_onmessage_with_constructor_is_still_detected():
    html = ("<script>var ws = new WebSocket('wss://h/ws');"
            "ws.onmessage = function(e) { document.body.innerHTML = e.data; };"
            "</script>")
    hits = websocket_xss.find_websocket_handlers(html)
    assert hits and hits[0]["exploitable"] is True
    assert websocket_xss.detect_websocket_usage(html)["has_websocket"] is True
