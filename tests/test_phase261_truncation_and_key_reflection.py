# -*- coding: utf-8 -*-
"""Phase 261: XSSMaze truncation + parameter-key reflection FN fixes.

Two server mazes escape the value-reflection pipeline for different reasons:

* ``realworld-level3`` / ``truncation-level4`` slice the reflected value to
  30 chars.  A normal marked payload is 35 chars, so its token falls past the
  cut and the scan never confirms; a compact 30-char svg payload fits whole.
* ``realworld-level5`` echoes the query parameter NAMES (``Parameters: search``)
  rather than any value, so the value marker never reflects and scanning stops
  before a payload is sent.  One synthetic key carrying the payload catches
  that carrier.

Fixtures reproduce both shapes locally, plus escaped controls.
"""
from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

from xssentinel.core import poc as poc_mod
from xssentinel.core import verifier
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner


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
        path = parsed.path
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        q = (dict(pairs).get("query") or "")
        if path in ("/realworld/level3/", "/truncation/level4/"):
            self._send("<html><body><div>" + q[:30] + "</div></body></html>")
            return
        if path == "/realworld/level5/":
            keys = ", ".join(k for k, _v in pairs)
            self._send("<html><body><div>Parameters: " + keys
                       + "</div></body></html>")
            return
        if path == "/safe/truncated-escaped/":
            self._send("<html><body><div>" + html.escape(q[:30])
                       + "</div></body></html>")
            return
        if path == "/safe/key-escaped/":
            keys = ", ".join(html.escape(k) for k, _v in pairs)
            self._send("<html><body><div>Parameters: " + keys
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


def _scan_target(url: str, params: dict | None = None):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    sc.scan_target(url, method="GET", params=params or {}, data={},
                   oob_collect=False)
    return sc, sc.findings


@pytest.mark.parametrize("path", [
    "/realworld/level3/",
    "/truncation/level4/",
])
def test_30_char_truncated_reflection_is_confirmed(base_url, path):
    _sc, findings = _scan_target(base_url + path, {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("param"),
                   f.data.get("payload"))
                  for f in findings]
    # The confirmed payload must fit the 30-char slice whole.
    assert len(hits[0].data.get("payload") or "") <= 30


def test_30_char_truncation_compact_token_survives_roundtrip():
    token = "xssv_abc"
    payload = f"<svg/onload=alert('{token}')>"
    assert len(payload) == 30
    assert verifier.payload_survived(
        f"<html><body>{payload}</body></html>", payload) is True


def test_truncated_escaped_control_is_clean(base_url):
    _sc, findings = _scan_target(
        base_url + "/safe/truncated-escaped/", {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]


def test_parameter_key_reflection_is_confirmed(base_url):
    _sc, findings = _scan_target(
        base_url + "/realworld/level5/", {"search": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and str(f.data.get("param") or "").startswith("(key:")]
    assert hits, [(f.data.get("type"), f.data.get("param"))
                  for f in findings]
    assert hits[0].data.get("param") == "(key:search)"


def test_escaped_parameter_key_control_is_clean(base_url):
    _sc, findings = _scan_target(
        base_url + "/safe/key-escaped/", {"search": "a"})
    hits = [f for f in findings
            if str(f.data.get("param") or "").startswith("(key:")]
    assert not hits, [(f.data.get("param"), f.data.get("payload"))
                      for f in hits]


def test_key_reflection_poc_puts_payload_in_the_key_slot():
    payload = "<svg/onload=alert('xssk_12345678')>"
    d = {
        "type": "reflected", "url": "http://t.example/realworld/level5/",
        "method": "GET", "param": "(key:search)", "param_in": "query",
        "payload": payload,
    }
    p = poc_mod.build_poc(d)
    assert "%3Csvg" in p.get("url", "") or "%3csvg" in p.get("url", "")
    assert "key%3Asearch" not in p.get("url", "")
    assert "curl" in p and p["curl"]
