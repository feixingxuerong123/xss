# -*- coding: utf-8 -*-
"""Phase 274: async default single-URL parity with sync Phase 259/265/268.

Async scanning a GET page used to probe only that GET surface.  A form
POST handler, an inline XHR JSON endpoint and a submit-then-revisit stored
reflection on the same page were reachable only with ``--crawl`` or by
hand-writing the endpoint.  These tests pin the async mirror against the
same fixtures sync already covers, plus the safety skips (logout,
password, hidden-only, 404 decoy action) and safe escaped controls.
"""
from __future__ import annotations

import asyncio
import html as html_mod
import json
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core.async_scanner import AsyncScanner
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


def _form(action: str, name: str = "q", field_type: str = "text") -> str:
    return (
        "<html><body><form action='%s' method='post'>"
        "<input type='%s' name='%s' value='a'>"
        "<input type='submit'></form></body></html>"
        % (action, field_type, name))


def _draft_page(action: str, preview: str = "") -> str:
    body = ("<html><body><form action='%s' method='post'>"
            "<input type='text' name='title' value='hello'>"
            "<input type='submit'></form>%s</body></html>" % (action, preview))
    return body


class _Handler(BaseHTTPRequestHandler):
    state: dict = {}
    lock = threading.Lock()
    log: list = []

    def log_message(self, *args):
        pass

    def _send(self, body: str, status: int = 200, headers: dict | None = None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _cookie_sid(self) -> str:
        raw = self.headers.get("Cookie") or ""
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return ""
        return c["sid"].value if "sid" in c else ""

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.lock:
            self.log.append(("GET", path))
        if path == "/form/level1/":
            self._send(_form("/form/level1/", "q"))
        elif path == "/form/level1-safe/":
            self._send(_form("/form/level1-safe/", "q"))
        elif path == "/offpath/":
            self._send(_form("/offpath-save", "q"))
        elif path == "/offpath-save":
            self._send("method not allowed", status=405)
        elif path == "/xhr/level3/":
            self._send(_JSON_GET.replace("__ACTION__", "/xhr/level3/"))
        elif path == "/xhr/level3-safe/":
            self._send(_JSON_GET.replace("__ACTION__",
                                         "/xhr/level3-safe/"))
        elif path == "/draft/":
            sid = self._cookie_sid()
            with self.lock:
                stored = self.state.get(sid, "")
            preview = ("<div id='preview'>" + stored + "</div>") if stored else ""
            self._send(_draft_page("/draft/save", preview))
        elif path == "/draft-safe/":
            sid = self._cookie_sid()
            with self.lock:
                stored = self.state.get(sid, "")
            preview = ("<div id='preview'>" + html_mod.escape(stored)
                       + "</div>") if stored else ""
            self._send(_draft_page("/draft-safe/save", preview))
        elif path in ("/draft/save", "/draft-safe/save"):
            self._send("method not allowed", status=405)
        elif path == "/logout-page/":
            self._send(_form("/logout", "q"))
        elif path == "/password-page/":
            self._send(_form("/password-change", "pass",
                             field_type="password"))
        elif path == "/hidden-only/":
            self._send("<html><body><form action='/hidden-submit' "
                       "method='post'><input type='hidden' name='tok' "
                       "value='1'></form></body></html>")
        elif path == "/decoy/":
            self._send(_form("/decoy-action", "q"))
        else:
            self._send("not found", status=404)

    def do_POST(self):
        path = urlsplit(self.path).path
        with self.lock:
            self.log.append(("POST", path))
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if path in ("/xhr/level3/", "/xhr/level3-safe/"):
            try:
                q = str(json.loads(body).get("query", ""))
            except Exception:
                q = ""
            if path.endswith("-safe/"):
                q = html_mod.escape(q)
            self._send("<html><body>" + q + "</body></html>")
            return
        if path in ("/draft/save", "/draft-safe/save"):
            title = (parse_qs(body, keep_blank_values=True).get("title")
                     or [""])[0]
            sid = self._cookie_sid() or ("s" + str(len(self.log)))
            with self.lock:
                self.state[sid] = title
            self._send("ok", headers={"Set-Cookie": "sid=" + sid + "; Path=/"})
            return
        field = parse_qs(body, keep_blank_values=True)
        q = (field.get("q") or field.get("pass") or field.get("tok")
             or [""])[0]
        if path == "/form/level1-safe/":
            q = html_mod.escape(q)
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


def _scan_async(url: str, **kw):
    sc = AsyncScanner(
        max_concurrent=4, per_host_delay=0.0, jitter=0.0, timeout=8,
        advanced_layers=True, dom_engine="off", max_payloads=14,
        max_transforms=12, **kw)
    async def _run():
        return [f async for f in sc.scan(url, "GET", {}, {})]
    return sc, asyncio.run(_run())


def _types(findings):
    return [(f.data.get("type"), f.data.get("param")) for f in findings]


def test_async_same_page_form_reflected(base_url):
    _sc, findings = _scan_async(base_url + "/form/level1/")
    assert any(f.data.get("type") == "reflected"
               and f.data.get("param") == "q" for f in findings), _types(findings)


def test_async_same_page_form_escaped_twin_clean(base_url):
    _sc, findings = _scan_async(base_url + "/form/level1-safe/")
    assert not [f for f in findings if f.data.get("param") == "q"], \
        _types(findings)


def test_async_cross_path_form_action_kept_when_not_404(base_url):
    _sc, findings = _scan_async(base_url + "/offpath/")
    assert any(f.data.get("type") == "reflected"
               and f.data.get("param") == "q" for f in findings), _types(findings)
    assert "/offpath-save" in [p for m, p in _Handler.log if m == "POST"]


def test_async_same_page_json_xhr(base_url):
    _sc, findings = _scan_async(base_url + "/xhr/level3/")
    assert any(f.data.get("type") == "reflected"
               and f.data.get("param") == "query" for f in findings), \
        _types(findings)


def test_async_same_page_json_escaped_twin_clean(base_url):
    _sc, findings = _scan_async(base_url + "/xhr/level3-safe/")
    assert not [f for f in findings if f.data.get("param") == "query"], \
        _types(findings)


def test_async_same_page_form_stored_roundtrip(base_url):
    _sc, findings = _scan_async(base_url + "/draft/")
    stored = [f for f in findings if f.data.get("type") == "stored"]
    assert stored, _types(findings)
    f = stored[0]
    assert f.data.get("param") == "title"
    assert f.data.get("proof", {}).get("inject_url", "").endswith(
        "/draft/save")
    assert f.data.get("proof", {}).get("view_url") == base_url + "/draft/"
    assert "same_page_form_roundtrip" in f.data.get("transform", [])


def test_async_same_page_stored_escaped_twin_clean(base_url):
    _sc, findings = _scan_async(base_url + "/draft-safe/")
    assert not [f for f in findings if f.data.get("type") == "stored"], \
        _types(findings)


def test_async_same_page_skips_unsafe_and_decoy_forms(base_url):
    for path in ("/logout-page/", "/password-page/", "/hidden-only/",
                 "/decoy/"):
        _sc, findings = _scan_async(base_url + path)
        assert not findings, (path, _types(findings))
    posted = {p for m, p in _Handler.log if m == "POST"}
    assert not (posted & {"/logout", "/password-change", "/hidden-submit",
                          "/decoy-action"}), posted


@pytest.mark.parametrize("path,param", [
    ("/form/level1/", "q"),
    ("/xhr/level3/", "query"),
])
def test_async_and_sync_find_same_same_page_reflection(base_url, path, param):
    sync = Scanner(requester=Requester(), advanced_layers=True,
                   verbose=False, dom_engine="static", max_payloads=14,
                   max_transforms=12, threads=1)
    sync.scan_target(base_url + path, method="GET", params={}, data={},
                     oob_collect=False)
    _sc, async_findings = _scan_async(base_url + path)

    def _hit(findings):
        return any(f.data.get("type") == "reflected"
                   and f.data.get("param") == param for f in findings)

    assert _hit(sync.findings), _types(sync.findings)
    assert _hit(async_findings), _types(async_findings)
