# -*- coding: utf-8 -*-
"""Phase 267: XSSMaze 2026-12-25 FN/FP root-cause fixes.

Covers the filter-bypass families added to the sync scanner
(fullwidth-angle NFKC, swapcase, HTML5 ``--!>`` comment close, quote-free
``alert`` calls, NUL/100-byte prefix bypass, attribute-name breakout,
nested ``javascript:``/``alert`` rejoin, JSONP ``application/javascript``),
the CSP/meta/JS-MIME verifier rules, DOM sink additions, the stored-DOM
false-positive parser fix, and dropping polyglot findings on non-HTML
responses.
"""
from __future__ import annotations

import json
import re
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, urlsplit

import pytest

from xssentinel.core import dom, verifier
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner

_STRIP_QUOTES_PARENS = re.compile(r"[\"'()`]")


def _route(path: str, raw_query: str, params: dict):
    """Return ``(status, headers, body)`` mirroring selected XSSMaze mazes."""
    q = (params.get("query") or params.get("url") or params.get("callback")
         or [""])[0]
    status = 200
    headers = {"Content-Type": "text/html; charset=utf-8"}
    if path == "/unicode/level2/":
        filtered = unicodedata.normalize(
            "NFKC", q.replace("<", "").replace(">", ""))
        body = f"<html><body><h1>Unicode</h1><div>{filtered}</div></body></html>"
    elif path == "/casemanip/level3/":
        body = f"<html><body><p>{q.swapcase()}</p></body></html>"
    elif path == "/basic/level7/":
        filtered = _STRIP_QUOTES_PARENS.sub("", q).replace("`", "")
        body = f"<html><body>{filtered}</body></html>"
    elif path == "/chain/level4/":
        filtered = re.sub(r"<[a-z]+", "", q)
        body = f"<html><body>{filtered}</body></html>"
    elif path == "/edge/level1/":
        check = q.split("\x00")[0]
        if "<" in check or ">" in check:
            body = "<html><body>Blocked</body></html>"
        else:
            body = f"<html><body>{q}</body></html>"
    elif path == "/waf-facade/level2/":
        window = q[:100]
        if re.search(r"<|>|script|\bon\w+=|<|>", window, re.I):
            status = 403
            body = "<html><body>AWS WAF blocked</body></html>"
        else:
            body = f"<html><body><div>{q}</div></body></html>"
    elif path == "/commentinj/level5/":
        body = f"<html><body><!-- {q.replace('-->', '')} --><p>ok</p></body></html>"
    elif path in ("/inframe/level3/", "/inframe/level4/"):
        filtered = q.replace("'", "").replace('"', "")
        filtered = filtered.lower().replace("javascript:", "")
        if path.endswith("4/"):
            filtered = filtered.replace("alert", "")
        body = f"<iframe src='{filtered}'></iframe>"
    elif path == "/url-param-ctx/level6/":
        body = f'<html><body><iframe src="/embed?id={q}"></iframe></body></html>'
    elif path == "/callback/level2/":
        headers["Content-Type"] = "application/javascript"
        cb = q.replace("(", "").replace(")", "")
        body = f'{cb}({{"data":"test"}})'
    elif path == "/callback/level1/":
        headers["Content-Type"] = "application/javascript"
        body = (f"/**/ typeof {q} === 'function' && "
                f"{q}({{\"data\":\"test\"}})")
    elif path == "/json/level2/":
        headers["Content-Type"] = "application/json"
        body = json.dumps({"echo": q, "safe": True})
    elif path == "/cspbypass/level6/":
        headers["Content-Security-Policy"] = "default-src 'self'; script-src *"
        body = f"<html><body><h1>CSP</h1><div>{q}</div></body></html>"
    elif path == "/modern-bypass/level23/":
        body = ("<!doctype html><html><head><meta charset='utf-8'>"
                f"{q}<meta http-equiv='Content-Security-Policy' "
                "content=\"default-src 'self'; script-src 'none';\">"
                "</head><body><p>portal</p></body></html>")
    elif path == "/hpp/level1/":
        pairs = [v for k, v in parse_qsl(raw_query,
                                         keep_blank_values=True)
                 if k == "query"]
        if not pairs:
            body = "<html><body>no query</body></html>"
        elif "<" in pairs[-1] or ">" in pairs[-1]:
            status = 403
            body = "<html><body>Blocked</body></html>"
        else:
            body = f"<html><body>{pairs[0]}</body></html>"
    elif path == "/":
        body = ("<html><body><form action='/' method='POST'>"
                "<input name='name'></form>"
                "<p>POST JSON with {\"name\": \"value\"}</p>"
                "<div id='x'></div><script>x.innerText = location.hash"
                "</script></body></html>")
    else:
        status = 404
        body = "<html><body>not found</body></html>"
    return status, headers, body


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/redirect/level1/":
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        params = parse_qs(parsed.query, keep_blank_values=True)
        status, headers, body = _route(parsed.path, parsed.query, params)
        data = body.encode("utf-8")
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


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


def _scan(base_url, path, param="query", url_suffix="", entry_pairs=None):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    if entry_pairs is not None:
        sc._entry_url_pairs = entry_pairs
    sc.scan_target(base_url + path + url_suffix, method="GET",
                   params={param: "a"}, data={}, oob_collect=False)
    return sc.findings


# --- verifier rules (Phase 267) -------------------------------------------

def test_html5_comment_close_is_normalized():
    html = "<html><body><!-- --!><script>alert('tok123')</script> --></body></html>"
    v = verifier.verify_semantic(html, "tok123")
    assert v["confirmed"] is True
    assert v["context"] == "script_block"


def test_meta_csp_only_applies_after_reflection():
    after = ("<html><head><script>alert('tok123')</script>"
             "<meta http-equiv='Content-Security-Policy' "
             "content=\"script-src 'none'\"></head></html>")
    assert verifier.verify_semantic(after, "tok123")["confirmed"] is True
    before = ("<html><head><meta http-equiv='Content-Security-Policy' "
              "content=\"script-src 'none'\">"
              "<script>alert('tok123')</script></head></html>")
    assert verifier.verify_semantic(before, "tok123")["confirmed"] is False


def test_external_script_requires_wildcard_or_host_source():
    html = "<html><head><script src='//cdn.example/tok123.js'></script></head></html>"
    hdr_ok = {"Content-Type": "text/html",
              "Content-Security-Policy": "default-src 'self'; script-src *"}
    v = verifier.verify_semantic(html, "tok123", response_headers=hdr_ok)
    assert v["confirmed"] is True
    assert v["context"] == "external_script"
    hdr_no = {"Content-Type": "text/html",
              "Content-Security-Policy": "default-src 'self'; script-src 'self'"}
    assert verifier.verify_semantic(
        html, "tok123", response_headers=hdr_no)["confirmed"] is False


def test_javascript_response_requires_top_level_danger_call():
    hdr = {"Content-Type": "application/javascript"}
    ok = verifier.verify_semantic(
        "alert`tok123`//({\"data\":\"test\"})", "tok123",
        response_headers=hdr)
    assert ok["confirmed"] is True
    assert ok["context"] == "js_response"
    wrapped = verifier.verify_semantic(
        "/**/ typeof alert`tok123`// === 'function' && "
        "alert`tok123`//({\"data\":\"test\"})", "tok123",
        response_headers=hdr)
    assert wrapped["confirmed"] is True
    assert wrapped["context"] == "js_response"
    bad = verifier.verify_semantic(
        "<script>alert('tok123')</script>", "tok123", response_headers=hdr)
    assert bad["confirmed"] is False


# --- DOM parser/sinks (Phase 267) -----------------------------------------

def test_angle_stripped_text_is_not_a_javascript_uri():
    stripped = ('<ul><li>Name: &lt;li&gt;&lt;a '
                'href="javascript:alert(1)"&gt;x&lt;/a&gt;&lt;/li&gt;</li></ul>')
    assert dom.analyze_handlers_and_uris(stripped) == []
    live = '<a href="javascript:alert(1)">x</a>'
    assert any(f["type"] == "javascript_uri"
               for f in dom.analyze_handlers_and_uris(live))


@pytest.mark.parametrize("code", [
    "el.innerText = location.hash",
    "document.execCommand('insertHTML', false, userInput)",
    "Object.assign(location, {href: userInput})",
    "location.assign(userInput)",
    "location.replace(userInput)",
    "import(userInput)",
])
def test_new_dom_sinks_detected(code):
    assert any(f["type"] in ("dom_sink", "dom_postmessage")
               for f in dom.analyze(code, is_html=False))


# --- scanner integration against faithful maze fixtures -------------------

@pytest.mark.parametrize("path,param", [
    ("/unicode/level2/", "query"),
    ("/casemanip/level3/", "query"),
    ("/basic/level7/", "query"),
    ("/chain/level4/", "query"),
    ("/edge/level1/", "query"),
    ("/waf-facade/level2/", "query"),
    ("/commentinj/level5/", "query"),
    ("/inframe/level3/", "url"),
    ("/inframe/level4/", "url"),
    ("/url-param-ctx/level6/", "query"),
    ("/callback/level2/", "callback"),
    ("/cspbypass/level6/", "query"),
    ("/modern-bypass/level23/", "query"),
])
def test_filter_bypass_family_is_detected(base_url, path, param):
    findings = _scan(base_url, path, param=param)
    assert findings, f"no finding for {path}"


def test_hpp_first_wins_detected(base_url):
    findings = _scan(
        base_url, "/hpp/level1/", param="query",
        entry_pairs=[("query", "safe"), ("query", "a")],
    )
    assert findings


def test_jsonp_wrapped_callback_is_detected(base_url):
    findings = _scan(base_url, "/callback/level1/", param="callback")
    assert findings


def test_redirect_destination_is_not_scanned_as_entry_page(base_url):
    # Entry 302 -> "/" whose DOM/JSON surface must not be attributed to the
    # redirect endpoint (or reported under the destination URL).
    findings = _scan(base_url, "/redirect/level1/", param="query")
    assert findings == []


def test_non_html_polyglot_reflection_is_not_reported(base_url):
    fresh = _scan(base_url, "/json/level2/", param="query")
    assert fresh == []
