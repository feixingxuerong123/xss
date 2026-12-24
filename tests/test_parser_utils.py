"""Direct tests for xssentinel.core.parser_utils (Phase 256)."""
from __future__ import annotations

import builtins

from xssentinel.core import parser_utils


def test_bs_parser_prefers_lxml_and_caches(monkeypatch):
    monkeypatch.delattr(parser_utils.bs_parser, "_cached", raising=False)
    first = parser_utils.bs_parser()
    assert first == "lxml"
    assert parser_utils.bs_parser._cached == "lxml"
    # Second call returns the cached value without probing imports again.
    orig_import = builtins.__import__

    def _fail_on_lxml(name, *a, **kw):
        if name == "lxml":
            raise AssertionError("cached bs_parser() must not re-import lxml")
        return orig_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", _fail_on_lxml)
    assert parser_utils.bs_parser() == "lxml"


def test_bs_parser_falls_back_to_html_parser_when_lxml_missing(monkeypatch):
    monkeypatch.delattr(parser_utils.bs_parser, "_cached", raising=False)
    real_import = builtins.__import__

    def _no_lxml(name, *a, **kw):
        if name == "lxml":
            raise ImportError("simulated missing lxml")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", _no_lxml)
    assert parser_utils.bs_parser() == "html.parser"
    assert parser_utils.bs_parser._cached == "html.parser"


def test_bs_parser_result_is_accepted_by_beautifulsoup():
    from bs4 import BeautifulSoup

    parser = parser_utils.bs_parser()
    assert parser in ("lxml", "html.parser")
    soup = BeautifulSoup("<div id='x'>ok</div>", parser)
    assert soup.find("div")["id"] == "x"
