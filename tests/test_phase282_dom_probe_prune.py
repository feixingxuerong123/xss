"""Phase 282: source-aware DOM probe pruning (bounded browser cost)."""
from __future__ import annotations

from xssentinel.core import dom_engine


def test_probe_sources_static_event_attr_has_no_source():
    html = ('<!DOCTYPE html><html><body>'
            '<div onmouseover="xssentinel_bench_probe">hover</div>'
            '</body></html>')
    assert dom_engine.dom_probe_sources(html) == set()


def test_probe_sources_inline_hash_only():
    html = ('<html><body><div id="out"></div><script>'
            "document.getElementById('out').innerHTML = "
            "location.hash.slice(1);</script></body></html>")
    assert dom_engine.dom_probe_sources(html) == {"location.hash"}


def test_probe_sources_search_and_postmessage():
    html = ('<html><body><script>'
            "var q = new URLSearchParams(location.search).get('q');"
            "window.addEventListener('message', function(e){"
            " document.body.innerHTML = e.data; });"
            '</script></body></html>')
    assert dom_engine.dom_probe_sources(html) == {
        "location.search", "postMessage"}


def test_probe_sources_external_script_is_unprunable():
    html = ('<html><body><script src="/app.js"></script>'
            '<script>var x = 1;</script></body></html>')
    assert dom_engine.dom_probe_sources(html) is None


def test_probe_sources_cookie_referrer_window_name():
    html = ('<html><body><script>'
            "var a = document.cookie, b = document.referrer, "
            "c = window.name;"
            '</script></body></html>')
    assert dom_engine.dom_probe_sources(html) == {
        "document.cookie", "document.referrer", "window.name"}


def test_probes_filter_to_relevant_channels():
    eng = dom_engine.DynamicDomAnalyzer()
    url = "http://127.0.0.1:18777/r/dom?q=1"
    full = eng._probes(url, "MK123")
    filtered = eng._probes(
        url, "MK123",
        page_html=("<html><body><script>"
                   "document.body.innerHTML = location.hash.slice(1);"
                   "</script></body></html>"))
    assert len(full) == 9
    assert [p["source"] for p in filtered] == ["location.hash"]


def test_analyze_skips_browser_when_no_sources(monkeypatch):
    eng = dom_engine.DynamicDomAnalyzer()
    monkeypatch.setattr(dom_engine.DynamicDomAnalyzer, "available",
                        staticmethod(lambda: True))

    def _must_not_launch():
        raise AssertionError("browser launched despite zero source probes")

    monkeypatch.setattr(dom_engine, "get_shared_browser", _must_not_launch)
    html = ('<html><body><div onmouseover="xssentinel_bench_probe">'
            'hover</div></body></html>')
    assert eng.analyze("http://127.0.0.1:1/x?q=1", page_html=html) == []
