"""Phase 280: optional Firefox/WebKit selection for the DOM engine."""
from __future__ import annotations

import logging
from pathlib import Path

from xssentinel.core import dom_engine


def test_dom_browser_defaults_to_chromium(monkeypatch):
    monkeypatch.delenv("XSSENTINEL_DOM_BROWSER", raising=False)
    assert dom_engine.dom_browser_name() == "chromium"


def test_dom_browser_accepts_supported_engines(monkeypatch):
    for name in ("chromium", "firefox", "webkit", " Firefox "):
        monkeypatch.setenv("XSSENTINEL_DOM_BROWSER", name)
        assert dom_engine.dom_browser_name() == name.strip().lower()


def test_dom_browser_unknown_falls_back_to_chromium(monkeypatch, caplog):
    monkeypatch.setenv("XSSENTINEL_DOM_BROWSER", "netscape")
    with caplog.at_level(logging.WARNING, logger=dom_engine.__name__):
        assert dom_engine.dom_browser_name() == "chromium"
    assert "Unknown XSSENTINEL_DOM_BROWSER" in caplog.text


def test_dom_browser_empty_falls_back_to_chromium(monkeypatch):
    monkeypatch.setenv("XSSENTINEL_DOM_BROWSER", "")
    assert dom_engine.dom_browser_name() == "chromium"


def test_windows_ci_covers_all_three_browser_engines():
    ci = (Path(__file__).resolve().parent.parent / ".github" /
          "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "browser: [chromium, firefox, webkit]" in ci
    assert "XSSENTINEL_DOM_BROWSER: ${{ matrix.browser }}" in ci
