# -*- coding: utf-8 -*-
"""Phase 259: XSSMaze server false-negative root-cause regressions.

Three gaps accounted for a sizeable slice of the 100 missed XSSMaze server
mazes:

1. ``path_xss.build_test_url`` replaced the FIRST substring occurrence in the
   path.  For ``/path/level1/a`` the segment ``a`` matched the ``a`` inside
   ``path``, so every path-payload request went to the wrong URL and
   ``path-level1..4`` all came back missed.
2. Scanning one URL never submitted the page's own ``<form>``: POST write
   endpoints (stored / storedpat / headless-generator / post / multipart)
   were only tested through their query string.  A bounded same-page form
   pass now fills and scans same-origin forms without following links, while
   refusing destructive / credential / file-upload forms.
3. A target that changes the *case* of reflected input (capitalize-first,
   titlecase words) made the probe marker fail an exact ``in`` test, so the
   parameter was declared "not reflected" before any payload was sent.

These fixtures reproduce the XSSMaze shapes locally on ephemeral ports; they
assert recovery of the vulnerable cases and a clean sheet on the
angle-bracket-stripping control.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from xssentinel.core import path_xss as px
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner


def _html_escape(value: str) -> str:
    return (value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def _q(query: str) -> str:
    return (parse_qs(query).get("query") or [""])[0]


def _form_q(body: str, name: str) -> str:
    return (parse_qs(body).get(name) or [""])[0]


def _strip_angles(value: str) -> str:
    return value.replace("<", "").replace(">")


class _Handler(BaseHTTPRequestHandler):
    logout_posts = 0
    account_posts = 0

    def log_message(self, *args):
        pass

    def _send(self, body: str, ctype: str = "text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        q = _q(parsed.query)

        if path.startswith("/path/level1/"):
            seg = unquote(path.rsplit("/", 1)[-1])
            self._send("Hi " + seg)
            return
        if path == "/casemanip/level2/":
            out = (q[0].upper() + q[1:]) if q else q
            self._send("<html><body>" + out + "</body></html>")
            return
        if path == "/casemanip/level6/":
            out = " ".join(w[:1].upper() + w[1:] for w in q.split(" "))
            self._send("<html><body>" + out + "</body></html>")
            return
        if path == "/stored/level1/":
            self._send(
                "<html><body><h1>Stored XSS Level 1</h1>"
                "<form method='post'><input name='query' value='a'>"
                "<input type='submit' value='Post'></form><ul></ul>"
                "</body></html>")
            return
        if path == "/stored/level2/":
            self._send(
                "<html><body><h1>Stored XSS Level 2</h1>"
                "<form method='post'><input name='query' value='a'>"
                "<input type='submit' value='Post'></form><ul></ul>"
                "</body></html>")
            return
        if path == "/storedpat/level1/":
            self._send(
                "<!doctype html><html><body><h1>Comments</h1>"
                "<form method='post'><input name='body' value='hi'>"
                "<button>Post</button></form><ul></ul></body></html>")
            return
        if path == "/headless-generator/level1/":
            self._send(
                "<form action='/headless-generator/level1/' method='post'>"
                "<textarea name='html'>&lt;h1&gt;Test&lt;/h1&gt;</textarea>"
                "<input type='submit' value='Generate PDF'></form>")
            return
        if path == "/logout-page/":
            self._send(
                "<html><body><form action='/logout/' method='post'>"
                "<input name='note' value='x'><button>Leave</button>"
                "</form></body></html>")
            return
        if path == "/password-page/":
            self._send(
                "<html><body><form action='/account/' method='post'>"
                "<input name='password' type='password'>"
                "<button>Login</button></form></body></html>")
            return
        self._send("ok")

    def do_POST(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if path == "/logout/":
            type(self).logout_posts += 1
            self._send("bye")
            return
        if path == "/account/":
            type(self).account_posts += 1
            self._send("ok")
            return
        if path == "/stored/level1/":
            q = _form_q(body, "query")
            self._send(
                "<html><body><h1>Stored XSS Level 1</h1>"
                "<form method='post'><input name='query' value='a'>"
                "<input type='submit' value='Post'></form>"
                "<ul><li>" + q + "</li></ul></body></html>")
            return
        if path == "/stored/level2/":
            q = _strip_angles(_form_q(body, "query"))
            self._send(
                "<html><body><h1>Stored XSS Level 2</h1>"
                "<form method='post'><input name='query' value='a'>"
                "<input type='submit' value='Post'></form>"
                "<ul><li>" + _html_escape(q) + "</li></ul></body></html>")
            return
        if path == "/storedpat/level1/":
            b = _form_q(body, "body")
            self._send(
                "<!doctype html><html><body><h1>Comments</h1>"
                "<form method='post'><input name='body' value='hi'>"
                "<button>Post</button></form><ul><li title=\"" + b + "\">"
                + _html_escape(b) + "</li></ul></body></html>")
            return
        if path == "/headless-generator/level1/":
            h = _form_q(body, "html")
            self._send(
                "<div class=\"pdf-preview\"><div class=\"rendered-content\">"
                + h + "</div></div>")
            return
        self._send("ok")


@pytest.fixture(scope="module")
def base_url():
    _Handler.logout_posts = 0
    _Handler.account_posts = 0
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


# --- path_xss.build_test_url unit -----------------------------------------

def test_path_build_test_url_replaces_last_segment_not_ancestor_substring():
    url = px.build_test_url(
        "http://h.example/path/level1/a", "a",
        "<img src=x onerror=alert(1)>")
    assert url == ("http://h.example/path/level1/"
                   "%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E")
    assert "/path/" in url, "the ancestor 'path' segment was rewritten"


def test_path_build_test_url_replaces_last_repeated_segment():
    url = px.build_test_url("http://h.example/a/keep/a?x=1", "a", "PAY")
    assert url == "http://h.example/a/keep/PAY?x=1"


def test_path_build_test_url_appends_when_segment_absent():
    url = px.build_test_url("http://h.example/search?q=1", "missing", "PAY")
    assert url == "http://h.example/search/PAY?q=1"


# --- integration: path reflection -----------------------------------------

def test_path_level1_reflection_is_found(base_url):
    base, _ = base_url
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    sc.scan_endpoint(base + "/path/level1/a", "GET", {}, {})
    types = [f.data.get("type") for f in sc.findings]
    assert "path_xss" in types, types


# --- integration: same-page form discovery --------------------------------

@pytest.mark.parametrize("path,field", [
    ("/stored/level1/", "query"),
    ("/storedpat/level1/", "body"),
    ("/headless-generator/level1/", "html"),
])
def test_same_page_form_post_is_discovered_and_confirmed(base_url, path, field):
    base, _ = base_url
    _sc, findings = _scan_target(base + path)
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == field]
    assert hits, [(f.data.get("type"), f.data.get("param"))
                  for f in findings]


def test_same_page_form_pass_keeps_angle_strip_control_clean(base_url):
    base, _ = base_url
    _sc, findings = _scan_target(base + "/stored/level2/")
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("severity"))
                      for f in hits]


def test_same_page_form_pass_skips_destructive_and_password_forms(base_url):
    base, srv = base_url
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    assert sc._discover_same_page_forms(base + "/logout-page/") == []
    assert sc._discover_same_page_forms(base + "/password-page/") == []
    assert _Handler.logout_posts == 0
    assert _Handler.account_posts == 0


# --- integration: case-mangled reflection ---------------------------------

@pytest.mark.parametrize("path", ["/casemanip/level2/", "/casemanip/level6/"])
def test_case_transformed_reflection_is_still_detected(base_url, path):
    base, _ = base_url
    _sc, findings = _scan_target(base + path, {"query": "a"})
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("param"))
                  for f in findings]
