# -*- coding: utf-8 -*-
"""Phase 268: remaining XSSMaze FN root-cause fixes.

Covers the final five real-XSSMaze misses from 2026-12-25:
- cookiectx-level2/3: cookie-name coverage (uid/next) plus bare JS and
  javascript: URI cookie payload shapes, with the escaped level4 control
  still silent.
- jf-xss-level1: ASCII-letter stripping before a bare script reflection ->
  letter-free JSFuck payload calling alert(<numeric token>).
- nonce-level3: CSP ``script-src 'self'`` same-origin external script after
  an attribute breakout; nonce-level2 control stays silent.
- modern-bypass-level1: same-page form POST + session-cookie revisit finds
  the stored preview; the finding is reported on the viewer URL.
"""
from __future__ import annotations

import html
import json
import secrets
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core import verifier
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner, _letter_free_alert_js

_DRAFTS: dict[str, str] = {}


def _cookie_map(header: str) -> dict:
    out = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _route(path: str, query: str, cookies: dict, headers: dict):
    qs = parse_qs(query, keep_blank_values=True)
    q = (qs.get("query") or [""])[0]
    headers = dict(headers)
    headers["Content-Type"] = "text/html; charset=utf-8"
    status = 200
    if path == "/cookiectx/level1/":
        theme = cookies.get("theme", "light")
        body = f"<html><body><div class={theme}>preferences</div></body></html>"
    elif path == "/cookiectx/level2/":
        uid = cookies.get("uid", "0")
        body = f"<html><body><script>var uid = {uid};</script></body></html>"
    elif path == "/cookiectx/level3/":
        nxt = cookies.get("next", "/")
        body = f'<html><body><a href="{nxt}">continue</a></body></html>'
    elif path == "/cookiectx/level4/":
        lang = cookies.get("lang", "en")
        body = (f"<html><body><p>Language: {html.escape(lang)}</p>"
                "</body></html>")
    elif path == "/jf/level1/":
        filtered = "".join(ch for ch in q if not ("a" <= ch.lower() <= "z"))
        body = f"<script>\n      {filtered}\n    </script>"
    elif path == "/nonce/level2/":
        nonce = secrets.token_hex(8)
        headers["Content-Security-Policy"] = (
            f"script-src 'nonce-{nonce}' 'unsafe-hashes'")
        body = (
            "<html><body>"
            f'<button onclick="handle(\'{q}\')">Click me</button>'
            f'<script nonce="{nonce}">'
            "function handle(x) { document.title = x; }"
            "</script></body></html>"
        )
    elif path == "/nonce/level3/":
        headers["Content-Security-Policy"] = "script-src 'self'"
        body = (
            "<html><head>\n"
            f'  <base href="{q}">\n'
            "  </head><body>\n"
            "  <script src=\"/js/app.js\"></script>\n"
            "  </body></html>"
        )
    elif path == "/modern-bypass/level1/preview":
        sid = cookies.get("session_id")
        view = (qs.get("view") or [""])[0]
        if sid and view == "draft" and _DRAFTS.get(sid):
            draft = _DRAFTS[sid]
            body = (
                "<!doctype html><html><head><title>Draft Preview</title>"
                "</head><body><h1>Draft Preview</h1>"
                f"<div class='preview-container'>{draft}</div></body></html>"
            )
        else:
            body = (
                "<!doctype html><html><head><title>Draft Editor</title>"
                "</head><body><h1>Draft Editor</h1>"
                "<form action='/modern-bypass/level1/save' method='post'>"
                "<textarea name='content'></textarea>"
                "<button type='submit'>Save Draft</button></form>"
                "</body></html>"
            )
    else:
        status = 404
        body = "<html><body>not found</body></html>"
    return status, headers, body


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, headers, body: bytes):
        self.send_response(status)
        for k, v in headers.items():
            if k.lower() == "set-cookie":
                self.send_header(k, v)
            else:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/modern-bypass/level1/save":
            self._send(405, {"Allow": "POST", "Content-Type": "text/html"},
                       b"<html><body>method not allowed</body></html>")
            return
        cookies = _cookie_map(self.headers.get("Cookie", ""))
        status, headers, body = _route(parsed.path, parsed.query, cookies, {})
        self._send(status, headers, body.encode("utf-8"))

    def do_POST(self):
        parsed = urlsplit(self.path)
        cookies = _cookie_map(self.headers.get("Cookie", ""))
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw, keep_blank_values=True)
        if parsed.path == "/modern-bypass/level1/save":
            sid = cookies.get("session_id") or (
                "sess_" + secrets.token_hex(6))
            _DRAFTS[sid] = (form.get("content") or [""])[0]
            body = json.dumps({"status": "success"}).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "Set-Cookie": f"session_id={sid}; path=/modern-bypass/level1/",
            }
            self._send(200, headers, body)
            return
        status, headers, body = _route(parsed.path, parsed.query, cookies, {})
        self._send(status, headers, body.encode("utf-8"))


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


def _scan(base_url, path, param="query", value="a", method="GET"):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=12, max_transforms=4,
                 threads=1)
    sc.scan_target(base_url + path, method=method, params={param: value},
                   data={}, oob_collect=False)
    return sc.findings


# --- verifier / helper units ---------------------------------------------

def test_external_script_self_allows_relative_same_origin():
    hdr = {"Content-Type": "text/html",
           "Content-Security-Policy": "script-src 'self'"}
    html_doc = ('<html><head><script src="/app.js"></script>'
                '<script src="/tok123.js"></script></head></html>')
    assert verifier.verify_semantic(
        html_doc, "tok123", response_headers=hdr,
        response_url="http://127.0.0.1:3001/nonce/level3/?query=/")[
            "confirmed"] is True
    # A lone injected script on a plain 'self' page has no pre-existing
    # same-origin script anchor -> rejected (strict-CSP lab FP guard).
    lone = '<html><head><script src="/tok123.js"></script></head></html>'
    assert verifier.verify_semantic(
        lone, "tok123", response_headers=hdr,
        response_url="http://127.0.0.1:3001/nonce/level3/?query=/")[
            "confirmed"] is False
    # No response URL -> relative src cannot be proven same-origin.
    assert verifier.verify_semantic(
        html_doc, "tok123", response_headers=hdr)["confirmed"] is False
    # Cross-origin absolute src is not allowed by 'self'.
    cross = ('<html><head><script src="/app.js"></script>'
             '<script src="http://evil.tld/tok123.js"></script></head></html>')
    assert verifier.verify_semantic(
        cross, "tok123", response_headers=hdr,
        response_url="http://127.0.0.1:3001/nonce/level3/?query=/")[
            "confirmed"] is False
    # Nonce-only CSP does not allow external src even same-origin.
    hdr2 = {"Content-Type": "text/html",
            "Content-Security-Policy": "script-src 'nonce-abc' 'unsafe-hashes'"}
    assert verifier.verify_semantic(
        html_doc, "tok123", response_headers=hdr2,
        response_url="http://127.0.0.1:3001/nonce/level2/")[
            "confirmed"] is False


def test_letter_free_alert_payload_has_no_letters_and_confirms():
    token = "741852963"
    payload = _letter_free_alert_js(token)
    assert not any(ch.isalpha() for ch in payload)
    assert f"({token})" in payload
    v = verifier.verify_semantic(f"<script>{payload}</script>", token)
    assert v["confirmed"] is True
    assert v["context"] == "script_block"


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_letter_free_alert_payload_executes_in_node():
    token = "741852963"
    payload = _letter_free_alert_js(token)
    js = ("globalThis.alert = (x) => console.log('ALERT', x);\n"
          + payload + ";")
    proc = subprocess.run(
        ["node", "-e", js], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, proc.stderr
    assert f"ALERT {token}" in proc.stdout


# --- cookie candidates ----------------------------------------------------

def test_cookie_uid_bare_js_detected(base_url):
    findings = _scan(base_url, "/cookiectx/level2/")
    assert findings
    f = findings[0]
    assert f.data["param"] == "(cookie:uid)"
    assert f.data["payload"].startswith("alert(")
    assert "<script" not in f.data["payload"]


def test_cookie_next_href_javascript_detected(base_url):
    findings = _scan(base_url, "/cookiectx/level3/")
    assert findings
    f = findings[0]
    assert f.data["param"] == "(cookie:next)"
    assert f.data["payload"].startswith("javascript:alert(")


def test_cookie_escaped_control_stays_silent(base_url):
    assert _scan(base_url, "/cookiectx/level4/") == []


# --- letter-stripped JS ---------------------------------------------------

def test_jf_letter_stripped_bare_script_detected(base_url):
    findings = _scan(base_url, "/jf/level1/")
    assert findings
    f = findings[0]
    assert "letter_stripped_jsfuck" in (f.data["transform"] or [])
    assert not any(ch.isalpha() for ch in f.data["payload"])


# --- CSP self external script --------------------------------------------

def test_nonce_level3_csp_self_attr_breakout_detected(base_url):
    findings = _scan(base_url, "/nonce/level3/", value="/")
    assert findings
    f = findings[0]
    assert f.data["context"] == "external_script"
    assert "<script src=\"/" in f.data["payload"]


def test_nonce_level2_control_stays_silent(base_url):
    assert _scan(base_url, "/nonce/level2/", value="a") == []


# --- same-page form stored roundtrip -------------------------------------

def test_modern_bypass_form_session_roundtrip_detected(base_url):
    findings = _scan(base_url, "/modern-bypass/level1/preview",
                     param="view", value="draft")
    assert findings
    f = findings[0]
    assert f.data["type"] == "stored"
    assert f.data["url"].endswith("/modern-bypass/level1/preview")
    assert f.data["proof"]["inject_url"].endswith("/modern-bypass/level1/save")
    assert f.data["proof"]["view_url"].endswith("/modern-bypass/level1/preview")


def test_modern_bypass_without_draft_view_stays_silent(base_url):
    assert _scan(base_url, "/modern-bypass/level1/preview",
                 param="view", value="list") == []
