# -*- coding: utf-8 -*-
"""Phase 273: benchmark ground-truth contracts found by the 2026-12-27 schedule.

Two distinct escapes made the full 193-case strict gate red while the 64-case
push slice stayed green:

  * Three "safe" strip-tags twins used ``re.sub(r"<[^>]*>", ...)``.  A payload
    with an UNCLOSED tag (``<img src=x onerror=...``, no ``>``) survived the
    regex; interpolated inside ``<div>...</div>`` the wrapper's own ``>``
    completed it into a live tag.  Chromium really executed ``onerror`` on
    /s/enc04, /s/null01 and /s/clob01.  The sanitizer now drops leftover '<'.
  * pos-jsonct-01 still expected the Phase-176g "low/low finding" contract,
    but Phase 267 deliberately suppresses non-HTML reflections altogether.
    The case is now ground_truth=safe + expect_no_findings=true so the
    benchmark locks the CURRENT contract instead of scoring the product's
    intentional behavior as an FN.
"""
from __future__ import annotations

import json
import os
import sys
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "benchmark"))

from benchmark.runner import _is_detected  # noqa: E402
from benchmark.server import (  # noqa: E402
    m_case_lower_strip, m_clobber_safe, m_null_byte_strip,
)


class _TagCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag.lower())


def _tags(html_text: str) -> list[str]:
    parser = _TagCollector()
    parser.feed(html_text)
    return parser.tags


def test_strip_tags_safe_twins_do_not_leave_an_unclosed_tag_executable():
    payload = '<img src=x onerror="window.__xss=1" '
    for name, rendered in (
            ("case_lower_strip", m_case_lower_strip(payload)[2]),
            ("null_byte_strip", m_null_byte_strip(payload)[2]),
            ("clobber_safe", m_clobber_safe(payload, {})[2]),
    ):
        assert "img" not in _tags(rendered), (
            f"{name} left an executable img tag in the safe template: "
            f"{rendered!r}")
        assert "<img" not in rendered.lower(), (
            f"{name} left a raw '<img' sequence: {rendered!r}")


def test_strip_tags_safe_twins_still_strip_complete_tags():
    payload = "<script>alert(1)</script><b>ok</b>"
    for name, rendered in (
            ("case_lower_strip", m_case_lower_strip(payload)[2]),
            ("null_byte_strip", m_null_byte_strip(payload)[2]),
            ("clobber_safe", m_clobber_safe(payload, {})[2]),
    ):
        tags = _tags(rendered)
        # clobber_safe has its own benign <script>; injected tags must vanish
        # (the injected script BODY may remain as inert text, which is fine).
        assert tags.count("script") == (1 if name == "clobber_safe" else 0)
        assert "b" not in tags
        assert "ok" in rendered


def test_strip_tags_safe_twins_mutation_payload_would_have_been_live():
    """The old regex is the reason; document it as a real mutation control."""
    import re
    old = re.sub(r"<[^>]*>", "", '<img src=x onerror="window.__xss=1" ')
    rendered = f"<div>{old}</div>"
    assert "img" in _tags(rendered), (
        "the old regex no longer produces a live tag; this test has gone vacuous")


def _manifest_case(case_id):
    with open(os.path.join(ROOT, "benchmark", "manifest.json"),
              encoding="utf-8") as fh:
        for c in json.load(fh)["cases"]:
            if c["id"] == case_id:
                return c
    raise AssertionError(f"manifest case {case_id!r} missing")


def test_pos_jsonct_01_locks_current_suppression_contract():
    case = _manifest_case("pos-jsonct-01")
    assert case["ground_truth"] == "safe"
    assert case.get("expect_no_findings") is True
    url = "http://127.0.0.1:18777/r/jsonct01?q=test"
    low = {"url": url, "type": "reflected", "severity": "low",
           "confidence": "low", "param": "q"}
    detected, count, _ = _is_detected({"findings": [low]}, case)
    assert detected is True and count == 1, (
        "Phase 267 suppresses non-HTML reflections outright; a low/low "
        "finding on pos-jsonct-01 is still a contract regression")
    detected, count, _ = _is_detected({"findings": []}, case)
    assert detected is False and count == 0


def test_hidden_param_enrichment_rededupes_endpoint_signatures(monkeypatch):
    """Phase 273: crawl gives both /form? and /form?q=; hidden-param mining
    can enrich the bare endpoint to the same signature.  It must collapse
    instead of scanning the same URL twice and emitting two findings."""
    from xssentinel.core.requester import Requester
    from xssentinel.core.scanner import Scanner

    base = "http://127.0.0.1:18777"
    seed = f"{base}/r/crawl01"
    form = f"{base}/r/formecho01"
    sc = Scanner(requester=Requester(timeout=2), dom_engine="off",
                 crawl=True, max_payloads=14, max_transforms=12)
    monkeypatch.setattr(sc, "_crawl_spa", lambda _url: [
        (form, "GET", {"q": "xss"}, {}),
        (form, "GET", {}, {}),
    ])
    monkeypatch.setattr(
        sc, "_mine_hidden_params",
        lambda ep_url, ep_method, ep_params, ep_data, bav=False: (
            {"q": "xss"} if not ep_params else {}))
    calls = []
    monkeypatch.setattr(
        sc, "scan_endpoint",
        lambda url, method="GET", params=None, data=None, req=None:
            calls.append((url, method, tuple(sorted((params or {}).keys())),
                          tuple(sorted((data or {}).keys())))))
    sc.scan_target(seed, "GET", {"q": "probe"}, {}, oob_collect=False)
    form_calls = [c for c in calls if c[0] == form]
    assert form_calls == [(form, "GET", ("q",), ())], calls
    assert calls[0] == (seed, "GET", ("q",), ()), calls


def test_async_non_html_suppression_matches_sync_allowlist():
    """Phase 273: helper semantics copied from scanner._record's Phase 267."""
    from xssentinel.core.async_scanner_common import (
        _non_html_grade, _non_html_reflection_suppressed,
    )
    h = {"Content-Type": "application/json; charset=utf-8"}
    assert _non_html_reflection_suppressed(h) is True
    assert _non_html_reflection_suppressed(
        {"Content-Type": "text/plain"}) is True
    assert _non_html_reflection_suppressed(
        {"Content-Type": "text/html; charset=utf-8"}) is False
    assert _non_html_reflection_suppressed(
        {"Content-Type": "application/xml"}) is False
    # JSONP / script responses are executable when confirmed as js_response.
    js = {"Content-Type": "application/javascript"}
    assert _non_html_reflection_suppressed(js, "js_response") is False
    assert _non_html_reflection_suppressed(js, "html_element") is True
    # XML is markup: grade stays high, not the old async low/low.
    assert _non_html_grade({"Content-Type": "application/xml"}) == (
        "high", "high")
    assert _non_html_grade(h) == ("low", "low")
