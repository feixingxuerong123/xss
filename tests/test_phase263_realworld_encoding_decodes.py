# -*- coding: utf-8 -*-
"""Phase 263: multi-encoding / HTML-entity XSSMaze shapes.

Covers the four remaining missed ``realworld-encoding`` levels:
- level1: four total URL decodes on the wire (framework + 3 handler decodes,
  with angle-bracket checks between handler decodes) -> triple-encoded value
  in the params dict (the HTTP client adds the fourth percent-encoding).
- level2: literal ``<``/``>`` rejected, then Unicode NFKC normalisation turns
  fullwidth forms back into ASCII markup.
- level3: literal ``<``/``>`` rejected, then one HTML-entity decode pass
  reconstructs markup (``&lt;svg ...&gt;``).
- level4: value is Base64-decoded then URL-decoded before reflection.

Each has an escaped-output twin that must stay clean.
"""
from __future__ import annotations

import base64
import html
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner


def _q(query: str) -> str:
    return (parse_qs(query, keep_blank_values=True).get("query") or [""])[0]


def _entity_decode_once(text: str) -> str:
    # Mirrors realworld_encoding_xss.cr level3's chained gsubs.
    for old, new in (
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", '"'),
        ("&#39;", "'"),
        ("&#x27;", "'"),
        ("&#x3c;", "<"),
        ("&#x3e;", ">"),
        ("&#x3C;", "<"),
        ("&#x3E;", ">"),
        ("&#60;", "<"),
        ("&#62;", ">"),
    ):
        text = text.replace(old, new)
    return text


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
        path = parsed.path
        if path == "/realworld-encoding/level1/":
            data = unquote(q)
            if "<" in data or ">" in data:
                self._send("Detect Special Character")
                return
            data = unquote(data)
            if "<" in data or ">" in data:
                self._send("Detect Special Character")
                return
            self._send("<html><body><div>" + unquote(data)
                       + "</div></body></html>")
            return
        if path == "/realworld-encoding/level1-safe/":
            data = unquote(q)
            if "<" in data or ">" in data:
                self._send("Detect Special Character")
                return
            data = unquote(data)
            if "<" in data or ">" in data:
                self._send("Detect Special Character")
                return
            self._send("<html><body><div>"
                       + html.escape(unquote(data)) + "</div></body></html>")
            return
        if path == "/realworld-encoding/level2/":
            if "<" in q or ">" in q:
                self._send("Detect Special Character")
                return
            self._send("<html><body><div>" + unicodedata.normalize("NFKC", q)
                       + "</div></body></html>")
            return
        if path == "/realworld-encoding/level2-safe/":
            if "<" in q or ">" in q:
                self._send("Detect Special Character")
                return
            norm = unicodedata.normalize("NFKC", q)
            self._send("<html><body><div>" + html.escape(norm)
                       + "</div></body></html>")
            return
        if path == "/realworld-encoding/level3/":
            if "<" in q or ">" in q:
                self._send("Detect Special Character")
                return
            self._send("<html><body><div>" + _entity_decode_once(q)
                       + "</div></body></html>")
            return
        if path == "/realworld-encoding/level3-safe/":
            if "<" in q or ">" in q:
                self._send("Detect Special Character")
                return
            self._send("<html><body><div>"
                       + html.escape(_entity_decode_once(q))
                       + "</div></body></html>")
            return
        if path == "/realworld-encoding/level4/":
            try:
                raw = base64.b64decode(q + "=" * (-len(q) % 4))
                decoded = unquote(raw.decode("utf-8"))
            except Exception:
                self._send("Decode Error")
                return
            self._send("<html><body><div>" + decoded
                       + "</div></body></html>")
            return
        if path == "/realworld-encoding/level4-safe/":
            try:
                raw = base64.b64decode(q + "=" * (-len(q) % 4))
                decoded = unquote(raw.decode("utf-8"))
            except Exception:
                self._send("Decode Error")
                return
            self._send("<html><body><div>" + html.escape(decoded)
                       + "</div></body></html>")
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


@pytest.mark.parametrize("path", [
    "/realworld-encoding/level1/",
    "/realworld-encoding/level2/",
    "/realworld-encoding/level3/",
    "/realworld-encoding/level4/",
])
def test_realworld_encoding_levels_are_confirmed(base_url, path):
    _sc, findings = _scan(base_url + path, {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("param"),
                   f.data.get("payload"))
                  for f in findings]


@pytest.mark.parametrize("path", [
    "/realworld-encoding/level1-safe/",
    "/realworld-encoding/level2-safe/",
    "/realworld-encoding/level3-safe/",
    "/realworld-encoding/level4-safe/",
])
def test_realworld_encoding_escaped_twins_are_clean(base_url, path):
    _sc, findings = _scan(base_url + path, {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]


def test_payload_survival_accepts_decoded_spellings():
    """Phase 263: encoded variants that the app decodes back into the exact
    executable payload must pass the survival gate."""
    from xssentinel.core import verifier
    from xssentinel.core.scanner import _fullwidth_markup

    tok = "xssv_deadbeef"
    payload = f"<svg onload=alert('{tok}')>"
    reflected = f"<html><body><div>{payload}</div></body></html>"
    triple = quote(quote(quote(payload, safe=""), safe=""), safe="")
    entity = (payload.replace("&", "&amp;").replace("<", "&lt;")
              .replace(">", "&gt;").replace('"', "&quot;")
              .replace("'", "&#39;"))
    b64_url = base64.b64encode(quote(payload, safe="").encode()).decode()
    assert tok in _fullwidth_markup(payload)
    for variant in (triple, entity, b64_url, _fullwidth_markup(payload)):
        assert verifier.payload_survived(reflected, variant) is True
    neutered = reflected.replace("alert(", "blocked(")
    assert verifier.payload_survived(neutered, triple) is False
