# -*- coding: utf-8 -*-
"""Phase 264: single-pass tag-regex strip (XSSMaze edgefilter-level2).

The endpoint removes every complete ``<...>`` substring and reflects the result
inside ``<div>...</div>``.  An unterminated tag never matches the regex, and
the page's own following ``</div>`` supplies the closing ``>``.  The safe twin
HTML-escapes the filtered value.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner

_TAG_RE = re.compile(r"<[^>]+>")


def _q(query: str) -> str:
    return (parse_qs(query, keep_blank_values=True).get("query") or [""])[0]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body: str):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        q = _q(parsed.query)
        filtered = _TAG_RE.sub("", q)
        if parsed.path == "/edgefilter/level2/":
            self._send("<html><head></head><body><h1>Edge Filter Level 2"
                       "</h1><div>" + filtered + "</div></body></html>")
            return
        if parsed.path == "/edgefilter/level2-safe/":
            self._send("<html><head></head><body><h1>Edge Filter Level 2"
                       "</h1><div>" + html.escape(filtered)
                       + "</div></body></html>")
            return
        if parsed.path in ("/decode/level1/", "/decode/level1-safe/",
                           "/dblenc/level3/", "/dblenc/level3-safe/"):
            try:
                out = base64.b64decode(q, validate=True).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                out = "Decode Error"
            self._send(html.escape(out)
                       if parsed.path.endswith("-safe/") else out)
            return
        if parsed.path in ("/decode/level3/", "/decode/level3-safe/"):
            try:
                data = unquote(q)
                if "<" in data:
                    self._send("Detect Special Character")
                    return
                out = unquote(data)
            except Exception:
                out = "Decode Error"
            self._send(html.escape(out)
                       if parsed.path.endswith("-safe/") else out)
            return
        if parsed.path in ("/decode/level4/", "/decode/level4-safe/"):
            try:
                data = base64.b64decode(q, validate=True)
                out = base64.b64decode(data, validate=True).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                out = "Decode Error"
            self._send(html.escape(out)
                       if parsed.path.endswith("-safe/") else out)
            return
        self._send("ok")


@pytest.fixture(scope="module")
def base_url():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _scan(url: str, params: dict | None = None):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    sc.scan_target(url, method="GET", params=params or {}, data={},
                   oob_collect=False)
    return sc, sc.findings


def test_edgefilter_level2_unterminated_tag_is_confirmed(base_url):
    _sc, findings = _scan(base_url + "/edgefilter/level2/", {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("payload"))
                  for f in findings]


def test_edgefilter_level2_escaped_twin_is_clean(base_url):
    _sc, findings = _scan(base_url + "/edgefilter/level2-safe/",
                          {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]


@pytest.mark.parametrize("path", ["/decode/level1/", "/dblenc/level3/"])
def test_single_base64_decode_containers_are_confirmed(base_url, path):
    _sc, findings = _scan(base_url + path, {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("payload"))
                  for f in findings]
    assert "b64_encode" in (hits[0].data.get("transform") or [])


@pytest.mark.parametrize("path", ["/decode/level1-safe/",
                                  "/dblenc/level3-safe/"])
def test_single_base64_escaped_twins_are_clean(base_url, path):
    _sc, findings = _scan(base_url + path, {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]


def test_decode_level3_double_url_decode_is_confirmed(base_url):
    _sc, findings = _scan(base_url + "/decode/level3/", {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("payload"))
                  for f in findings]
    assert "double_url_encode" in (hits[0].data.get("transform") or [])


def test_decode_level3_escaped_twin_is_clean(base_url):
    _sc, findings = _scan(base_url + "/decode/level3-safe/",
                          {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]


def test_decode_level4_double_base64_is_confirmed(base_url):
    _sc, findings = _scan(base_url + "/decode/level4/", {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("payload"))
                  for f in findings]
    assert "b64x2_encode" in (hits[0].data.get("transform") or [])


def test_decode_level4_escaped_twin_is_clean(base_url):
    _sc, findings = _scan(base_url + "/decode/level4-safe/",
                          {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]
