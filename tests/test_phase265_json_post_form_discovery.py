# -*- coding: utf-8 -*-
"""Phase 265: JSON POST XHR discovered from inline page scripts.

XSSMaze ``postmethod-level1..6`` are all POST endpoints whose GET side only
renders a form.  Five are plain form posts; ``level3`` instead builds a JSON
body in inline JavaScript and sends it with XMLHttpRequest.  The form pass
already covered the five form posts, but the JSON XHR endpoint was invisible:
the page's ``<form>`` has no action/method, and scanning it as GET never
reaches ``env.params.json``.

The fixtures below reproduce all six endpoints, a JSON escaped-output control,
plus unit checks for the bounded inline-script miner.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core import js_miner
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner

_JSON_GET = (
    "<html><body><form id='f'><input type='text' name='query' value='a'>"
    "<input type='submit' onclick='send();return false;'></form>\n"
    "  <script>function send(){var x=new XMLHttpRequest();"
    "x.open('POST','__ACTION__');"
    "x.setRequestHeader('Content-Type','application/json;charset=UTF-8');"
    "x.send(JSON.stringify({query:document.querySelector("
    "'input[name=query]').value}));}</script></body></html>"
)


def _form(action: str, name: str = "query") -> str:
    return (
        "<html><body><form action='%s' method='post'>"
        "<input type='text' name='%s' value='a'>"
        "<input type='submit'></form></body></html>" % (action, name))


def _strip_angles(value: str) -> str:
    return value.replace("<", "").replace(">", "")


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
        path = urlsplit(self.path).path
        if path == "/postmethod/level1/":
            self._send(_form("/postmethod/level1/", "query"))
        elif path == "/postmethod/level2/":
            self._send(_form("/postmethod/level2/", "query"))
        elif path == "/postmethod/level3/":
            self._send(_JSON_GET.replace("__ACTION__", "/postmethod/level3/"))
        elif path == "/postmethod/level3-safe/":
            self._send(_JSON_GET.replace("__ACTION__",
                                         "/postmethod/level3-safe/"))
        elif path == "/postmethod/level4/":
            self._send(_form("/postmethod/level4/", "query"))
        elif path == "/postmethod/level5/":
            self._send(_form("/postmethod/level5/", "name"))
        elif path == "/postmethod/level6/":
            self._send(_form("/postmethod/level6/", "query"))
        else:
            self._send("ok")

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if path in ("/postmethod/level3/", "/postmethod/level3-safe/"):
            try:
                import json
                q = str(json.loads(body).get("query", ""))
            except Exception:
                q = ""
            if path.endswith("-safe/"):
                q = (q.replace("&", "&amp;").replace("<", "&lt;")
                     .replace(">", "&gt;").replace('"', "&quot;"))
            self._send("<html><body>" + q + "</body></html>")
            return
        field = "name" if path.endswith("/level5/") else "query"
        q = (parse_qs(body, keep_blank_values=True).get(field) or [""])[0]
        if path == "/postmethod/level2/":
            self._send('<html><body><input type="text" value="'
                       + q + '"></body></html>')
        elif path == "/postmethod/level4/":
            self._send('<html><body><script>var x = "' + q
                       + '";</script></body></html>')
        elif path == "/postmethod/level6/":
            q = _strip_angles(q)
            self._send('<html><body><input type="text" value="'
                       + q + '"></body></html>')
        else:
            self._send("<html><body>" + q + "</body></html>")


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


def _scan_target(url: str):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    sc.scan_target(url, method="GET", params={}, data={},
                   oob_collect=False)
    return sc, sc.findings


# --- pure inline-script miner ---------------------------------------------

def test_extract_json_post_endpoints_xhr_shape():
    js = (
        "var x=new XMLHttpRequest();"
        "x.open('POST','/postmethod/level3/');"
        "x.setRequestHeader('Content-Type','application/json;charset=UTF-8');"
        "x.send(JSON.stringify({query:document.querySelector("
        "'input[name=query]').value}));")
    assert js_miner.extract_json_post_endpoints(js) == [
        ("/postmethod/level3/", ("query",))]


def test_extract_json_post_endpoints_fetch_and_fallback_keys():
    js = (
        "fetch('/api/search', {method: 'POST', headers: "
        "{'Content-Type': 'application/json'}, body: JSON.stringify(payload)});")
    assert js_miner.extract_json_post_endpoints(
        js, fallback_keys=["search", "password"]) == [
        ("/api/search", ("search",))]


def test_extract_json_post_endpoints_ignores_get_and_plain_text():
    js = (
        "fetch('/api/get', {method: 'GET', body: JSON.stringify({q: x})});"
        "var x=new XMLHttpRequest();"
        "x.open('POST','/api/plain');x.send('q=' + x);")
    assert js_miner.extract_json_post_endpoints(js) == []


def test_same_page_json_discovery_respects_safety_and_fallback():
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    sc._same_page_final_url = "http://example.test/form"
    sc._same_page_html = (
        "<form action='/api/search' method='post'>"
        "<input name='search' value='a'></form>"
        "<script>var x=new XMLHttpRequest();"
        "x.open('POST','/api/search');"
        "x.setRequestHeader('Content-Type','application/json');"
        "x.send(JSON.stringify(payload));"
        "var y=new XMLHttpRequest();"
        "y.open('POST','/api/delete-account');"
        "y.setRequestHeader('Content-Type','application/json');"
        "y.send(JSON.stringify({query:'a'}));</script>")
    found = sc._discover_same_page_json_apis("http://example.test/form")
    assert found == [
        ("http://example.test/api/search", "POST", {},
         {"search": "a"})]


# --- integration: all six postmethod endpoints ----------------------------

@pytest.mark.parametrize("path,field", [
    ("/postmethod/level1/", "query"),
    ("/postmethod/level2/", "query"),
    ("/postmethod/level3/", "query"),
    ("/postmethod/level4/", "query"),
    ("/postmethod/level5/", "name"),
    ("/postmethod/level6/", "query"),
])
def test_postmethod_levels_are_confirmed(base_url, path, field):
    _sc, findings = _scan_target(base_url + path)
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == field]
    assert hits, [(f.data.get("type"), f.data.get("param"))
                  for f in findings]


def test_postmethod_level3_escaped_twin_is_clean(base_url):
    _sc, findings = _scan_target(base_url + "/postmethod/level3-safe/")
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]
