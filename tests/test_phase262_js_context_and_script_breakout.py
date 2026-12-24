# -*- coding: utf-8 -*-
"""Phase 262: JS-string / template-literal / script-tag breakout cases.

XSSMaze's jsescape-level2/3, realworld-level7 and realworld-encoding-level8
all place the probe inside a JS string literal (or template literal) and
escape only some quote characters.  The payload that works in every one is
closing the script element with ``</script><script>alert(1)</script>`` --
it contains no quote for the server to escape and is unaffected by the
flawed backslash/quote escaping.

Fixture also covers edgefilter-level5 (angle brackets and quotes stripped,
raw JS statement context) as a nearby raw-JS shape.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner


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
        path = parsed.path
        q = _q(parsed.query)
        if path == "/jsescape/level2/":
            escaped = q.replace("'", "\\'")
            self._send("<html><body><script>var msg = '" + escaped
                       + "';</script></body></html>")
            return
        if path == "/jsescape/level3/":
            escaped = q.replace('"', '\\"').replace("'", "\\'")
            self._send("<html><body><script>var msg = `" + escaped
                       + "`;</script></body></html>")
            return
        if path == "/realworld/level7/":
            escaped = q.replace("'", "\\'")
            self._send(
                "<html><body><script>var x = '" + escaped
                + "'; document.getElementById('out').textContent = x;"
                + "</script><div id=\"out\"></div></body></html>")
            return
        if path == "/realworld-encoding/level8/":
            escaped = (q.replace("\\", "\\\\").replace('"', '\\"')
                       .replace("'", "\\'"))
            self._send(
                "<html><body><h1>JSON</h1><div id='output'></div>"
                "<script>var config = {\"name\": \"" + escaped
                + "\"}; document.getElementById('output').textContent = "
                + "config.name;</script></body></html>")
            return
        if path == "/edgefilter/level5/":
            filtered = (q.replace("<", "").replace(">", "")
                        .replace('"', "").replace("'", ""))
            self._send("<html><body><script>var x=" + filtered
                       + ";</script></body></html>")
            return
        if path == "/safe/js-escaped/":
            escaped = (q.replace("\\", "\\\\").replace("'", "\\'")
                       .replace('"', '\\"')
                       .replace("<", "\\x3c").replace(">", "\\x3e"))
            self._send("<html><body><script>var msg = '" + escaped
                       + "';</script></body></html>")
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
    "/jsescape/level2/",
    "/jsescape/level3/",
    "/realworld/level7/",
    "/realworld-encoding/level8/",
    "/edgefilter/level5/",
])
def test_js_context_xssmaze_shapes_are_confirmed(base_url, path):
    _sc, findings = _scan_target(base_url + path, {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("param"),
                   f.data.get("payload"))
                  for f in findings]


def test_safe_js_escaped_control_is_clean(base_url):
    _sc, findings = _scan_target(base_url + "/safe/js-escaped/",
                                 {"query": "a"})
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]
