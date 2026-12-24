# -*- coding: utf-8 -*-
"""Phase 260: XSSMaze header-context / header-list false-negative fixes.

Five server mazes were missed by the old single-shape header probe:

* ``headerinj-level3`` -- X-Forwarded-For reflected inside an HTML comment;
  the fixed ``<svg/onload=...>`` probe is swallowed by the comment.
* ``headerinj-level5`` -- Accept-Language reflected inside ``<span lang="...">``;
  the fixed probe lands inside the attribute and never executes.
* ``headerinj-level6`` -- X-Debug reflected only when ``?debug=1`` is on the
  request, but the header layer dropped the endpoint's GET params and never
  searched ``X-Debug``.
* ``header-level3`` -- Authorization was not in the injectable header list.
* ``multipart-level3`` -- Accept was not in the injectable header list.

These local fixtures reproduce those response shapes and assert both the
vulnerable cases and an escaped-reflection control.
"""
from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core import header_xss as header_mod
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner


class _Handler(BaseHTTPRequestHandler):
    debug_queries_seen = 0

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

        if path == "/headerinj/level3/":
            xff = self.headers.get("X-Forwarded-For", "")
            self._send(
                "<html><body><!-- Client IP: " + xff
                + " --><p>Welcome</p></body></html>")
            return
        if path == "/headerinj/level5/":
            lang = self.headers.get("Accept-Language", "en")
            self._send(
                "<html><body><span lang=\"" + lang
                + "\">Localized content</span></body></html>")
            return
        if path == "/headerinj/level6/":
            if parse_qs(parsed.query).get("debug", [""])[0] == "1":
                type(self).debug_queries_seen += 1
                x_debug = self.headers.get("X-Debug", "")
                self._send(
                    "<html><body><p>Debug info: " + x_debug
                    + "</p></body></html>")
            else:
                self._send(
                    "<html><body><p>Debug mode disabled.</p></body></html>")
            return
        if path == "/header/level3/":
            self._send(self.headers.get("Authorization", ""))
            return
        if path == "/multipart/level3/":
            accept = self.headers.get("Accept", "text/html")
            self._send(
                "<html><body><h1>Multipart XSS Level 3</h1>"
                "<div>Accept: " + accept + "</div></body></html>")
            return
        if path == "/safe/escaped-xff/":
            xff = html.escape(self.headers.get("X-Forwarded-For", ""))
            self._send(
                "<html><body><!-- Client IP: " + xff
                + " --><p>Escaped</p></body></html>")
            return
        self._send("ok")


@pytest.fixture(scope="module")
def base_url():
    _Handler.debug_queries_seen = 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", srv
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


def _header_hits(findings):
    return [f for f in findings if f.data.get("type") == "header_xss"]


# --- unit: dynamic-marker context hints -----------------------------------
def test_analyze_response_uses_the_callers_marker():
    comment = header_mod.analyze_response(
        "<!-- Client IP: <svg/onload=alert('tok123')> -->",
        "X-Forwarded-For", "tok123")
    assert comment["reflected"] is True
    assert comment["context_hint"] == "comment"
    attr = header_mod.analyze_response(
        '<span lang="<svg/onload=alert(\'tok456\')>">x</span>',
        "Accept-Language", "tok456")
    assert attr["reflected"] is True
    assert attr["context_hint"] == "attribute"


# --- integration: five previously missed header shapes --------------------
@pytest.mark.parametrize("path,header,params", [
    ("/headerinj/level3/", "X-Forwarded-For", None),
    ("/headerinj/level5/", "Accept-Language", None),
    ("/headerinj/level6/", "X-Debug", {"debug": "1"}),
    ("/header/level3/", "Authorization", None),
    ("/multipart/level3/", "Accept", None),
])
def test_header_context_maze_cases_are_confirmed(base_url, path, header,
                                                 params):
    base, _srv = base_url
    _sc, findings = _scan_target(base + path, params)
    params_seen = [f.data.get("param") for f in _header_hits(findings)]
    assert f"(header:{header})" in params_seen, (
        f"{path} via {header} was not confirmed; header findings were "
        f"{params_seen}")


def test_x_debug_probe_carries_debug_query(base_url):
    base, _srv = base_url
    _scan_target(base + "/headerinj/level6/", {"debug": "1"})
    assert _Handler.debug_queries_seen > 0, (
        "header probes dropped the debug=1 query, so X-Debug was never "
        "reflected")


# --- control: escaped header reflection stays clean -----------------------
def test_escaped_header_reflection_is_not_confirmed(base_url):
    base, _srv = base_url
    _sc, findings = _scan_target(base + "/safe/escaped-xff/")
    hits = _header_hits(findings)
    assert not hits, [(f.data.get("param"), f.data.get("payload"))
                      for f in hits]
