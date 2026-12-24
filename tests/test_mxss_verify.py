"""Direct regression tests for xssentinel.core.mxss_verify.

Phase 255: this module had zero direct test references before.  Covers the
pure helpers (marker_in_exec_context), the vector corpus contract, the
graceful-degradation paths of verify_mutation, and verify_vector_set wiring.
The live Chromium round-trip itself is exercised by browser opt-in suites;
these tests run without launching a browser.
"""
from __future__ import annotations

import asyncio

from xssentinel.core import mxss_verify as mv


def test_vector_corpus_is_populated_with_marker_placeholders():
    assert len(mv.MXSS_VECTORS) >= 10
    payloads = mv._payloads()
    assert payloads == [p for p, _ in mv.MXSS_VECTORS]
    for payload, desc in mv.MXSS_VECTORS:
        assert isinstance(payload, str) and payload
        assert mv.MARK in payload
        assert isinstance(desc, str) and desc
    # Distinct descriptions document distinct mutation families.
    descriptions = [d for _, d in mv.MXSS_VECTORS]
    assert len(set(descriptions)) == len(descriptions)


def test_marker_in_exec_context_empty_inputs():
    assert mv.marker_in_exec_context("", "MARK") is False
    assert mv.marker_in_exec_context("<script>MARK</script>", "") is False
    assert mv.marker_in_exec_context(None, "MARK") is False


def test_marker_in_exec_context_script_block():
    assert mv.marker_in_exec_context(
        "<script>alert('__MXSS__')</script>", "__MXSS__") is True
    assert mv.marker_in_exec_context(
        '<SCRIPT type="text/javascript">var a="__MXSS__";</SCRIPT>', "__MXSS__") is True


def test_marker_in_exec_context_event_handler_attributes():
    assert mv.marker_in_exec_context(
        '<img src=x onerror="alert(\'__MXSS__\')">', "__MXSS__") is True
    assert mv.marker_in_exec_context(
        "<img src=x onerror='alert(__MXSS__)'>", "__MXSS__") is True
    assert mv.marker_in_exec_context(
        "<img src=x onerror=alert(__MXSS__)>", "__MXSS__") is True
    # Marker in a non-handler attribute is inert.
    assert mv.marker_in_exec_context(
        '<img src="__MXSS__" alt="x">', "__MXSS__") is False


def test_marker_in_exec_context_javascript_uri():
    assert mv.marker_in_exec_context(
        '<a href="javascript:alert(\'__MXSS__\')">x</a>', "__MXSS__") is True
    assert mv.marker_in_exec_context(
        "<form action=javascript:alert(__MXSS__)>", "__MXSS__") is True
    assert mv.marker_in_exec_context(
        '<svg><a xlink:href="javascript:alert(\'__MXSS__\')"></a></svg>',
        "__MXSS__") is True
    assert mv.marker_in_exec_context(
        '<a href="https://example.com/__MXSS__">x</a>', "__MXSS__") is False


def test_marker_in_exec_context_ignores_escaped_or_encoded_marker():
    assert mv.marker_in_exec_context(
        "&lt;script&gt;alert('__MXSS__')&lt;/script&gt;", "__MXSS__") is False
    assert mv.marker_in_exec_context(
        '<img src=x onerror="&#95;&#95;MXSS&#95;&#95;">', "__MXSS__") is False


def test_marker_in_exec_context_ignores_handler_text_inside_other_attribute():
    # Regression: free-form regex used to see `onerror=` inside alt="...".
    assert mv.marker_in_exec_context(
        '<img alt="x onerror=alert(\'__MXSS__\')">', "__MXSS__") is False
    assert mv.marker_in_exec_context(
        '<div data-href="javascript:alert(\'__MXSS__\')"></div>',
        "__MXSS__") is False


def test_executable_readback_js_is_constant_and_reports_exec_nodes():
    js = mv._executable_readback_js("<img src=x>", "__MXSS__")
    assert js == mv._SERIALIZED_READBACK_JS
    assert "execNodes" in js
    assert "bodyMark" in js


def test_verify_mutation_refuses_when_event_loop_is_running():
    async def _inside_loop():
        return mv.verify_mutation('<img src=x onerror=alert(__MXSS__)>')

    res = asyncio.run(_inside_loop())
    assert res["available"] is False
    assert res["dangerous"] is False
    assert res["roundtrips"] == []
    assert "event loop" in res["detail"]


def test_verify_mutation_reports_unavailable_when_browser_init_fails(monkeypatch):
    import xssentinel.core.dom_engine as de

    def _boom():
        raise RuntimeError("no browser here")

    monkeypatch.setattr(de, "get_shared_browser", _boom)
    monkeypatch.setattr(de, "_loop_running", lambda: False)
    res = mv.verify_mutation('<img src=x onerror=alert(__MXSS__)>')
    assert res["available"] is False
    assert res["dangerous"] is False
    assert "playwright unavailable" in res["detail"]
    assert "no browser here" in res["detail"]


def test_verify_vector_set_uses_corpus_descriptions(monkeypatch):
    calls = []

    def fake_verify(payload, marker=None, rounds=2, timeout=15):
        calls.append(payload)
        return {"available": False, "dangerous": False, "roundtrips": []}

    monkeypatch.setattr(mv, "verify_mutation", fake_verify)
    results = mv.verify_vector_set()
    assert len(results) == len(mv.MXSS_VECTORS)
    assert calls == [p for p, _ in mv.MXSS_VECTORS]
    assert [r["vector"] for r in results] == [d for _, d in mv.MXSS_VECTORS]
