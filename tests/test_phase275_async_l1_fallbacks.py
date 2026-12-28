# -*- coding: utf-8 -*-
"""Phase 275: async parity for the sync Phase 262-268 L1 fallback family.

Each paired fixture has a vulnerable route and an escaped twin, so the tests
prove both detection and the false-positive guard for the async engine:

* letter-stripped JSFuck (jf-xss-level1)
* CSP ``'self'`` external script with attribute breakout (nonce-level3)
* Unicode NFKC / HTML-entity / Base64 / triple-URL decode stacks
* unterminated tag (edgefilter-level2) and bare event attributes
* CSP wildcard external script, JSONP JavaScript MIME, HPP first-wins
* quote-free JS stamp, digit prefix window, filter-shape bypasses
"""
from __future__ import annotations

from xssentinel.core.async_scanner import AsyncScanner

import asyncio
import base64
import binascii
import html
import json
import re
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

import pytest

_TAG_RE = re.compile(r"<[^>]+>")
_QUOTE_PAREN_RE = re.compile(r"[\"'()`]")
_EVENT_DENY3 = re.compile(
    r"on(error|load|click|mouseover|focus|blur|keypress)", re.I)
_EVENT_DENY5 = re.compile(r"on(?:click|dblclick|pointerover)", re.I)


def _q(params: dict, name: str = "query") -> str:
    return (params.get(name) or [""])[0]


def _entity_decode_once(text: str) -> str:
    for old, new in (
        ("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"),
        ("&quot;", '"'), ("&#39;", "'"), ("&#x27;", "'"),
        ("&#x3c;", "<"), ("&#x3e;", ">"), ("&#x3C;", "<"),
        ("&#x3E;", ">"), ("&#60;", "<"), ("&#62;", ">"),
    ):
        text = text.replace(old, new)
    return text


def _encode_first_n(text: str, n: int = 10) -> str:
    prefix = text[:n]
    encoded = re.sub(
        r"[A-Za-z]", lambda m: "&#x%x;" % ord(m.group(0)), prefix)
    return encoded + text[n:]


def _route(path: str, raw_query: str, params: dict):
    q = _q(params)
    headers = {"Content-Type": "text/html; charset=utf-8"}
    status = 200
    if path == "/jf/level1/":
        filtered = "".join(
            ch for ch in q if not ("a" <= ch.lower() <= "z"))
        body = f"<html><body><script>\n      {filtered}\n    </script></body></html>"
    elif path == "/jf/level1-safe/":
        filtered = "".join(
            ch for ch in q if not ("a" <= ch.lower() <= "z"))
        body = f"<html><body><div>{html.escape(filtered)}</div></body></html>"
    elif path == "/nonce/level3/":
        headers["Content-Security-Policy"] = "script-src 'self'"
        body = ("<html><head>\n"
                f'  <base href="{q}">\n'
                "  <script src=\"/js/app.js\"></script>\n"
                "  </head><body>ok</body></html>")
    elif path == "/nonce/level3-safe/":
        headers["Content-Security-Policy"] = "script-src 'self'"
        body = ("<html><head>\n"
                f'  <base href="{html.escape(q, quote=True)}">\n'
                "  <script src=\"/js/app.js\"></script>\n"
                "  </head><body>ok</body></html>")
    elif path in ("/unicode/level2/", "/unicode/level2-safe/"):
        if "<" in q or ">" in q:
            body = "<html><body>Detect Special Character</body></html>"
        else:
            norm = unicodedata.normalize("NFKC", q)
            out = html.escape(norm) if path.endswith("-safe/") else norm
            body = f"<html><body><h1>Unicode</h1><div>{out}</div></body></html>"
    elif path.startswith("/realworld-encoding/level1"):
        data = unquote(q)
        if "<" in data or ">" in data:
            body = "Detect Special Character"
        else:
            data = unquote(data)
            if "<" in data or ">" in data:
                body = "Detect Special Character"
            else:
                out = unquote(data)
                if path.endswith("-safe/"):
                    out = html.escape(out)
                body = f"<html><body><div>{out}</div></body></html>"
    elif path.startswith("/realworld-encoding/level3"):
        if "<" in q or ">" in q:
            body = "Detect Special Character"
        else:
            out = _entity_decode_once(q)
            if path.endswith("-safe/"):
                out = html.escape(out)
            body = f"<html><body><div>{out}</div></body></html>"
    elif path.startswith("/realworld-encoding/level4"):
        try:
            raw = base64.b64decode(q + "=" * (-len(q) % 4))
            decoded = unquote(raw.decode("utf-8"))
        except Exception:
            decoded = None
        if decoded is None:
            body = "Decode Error"
        else:
            out = html.escape(decoded) if path.endswith("-safe/") else decoded
            body = f"<html><body><div>{out}</div></body></html>"
    elif path.startswith("/decode-binary/level1"):
        # Mirrors real XSSMaze decode-level1 / realworld-encoding-level4:
        # invalid Base64 decodes to raw non-UTF-8 bytes (no error wrapper) and
        # valid Base64 is reflected as a bare fragment, not inside <html>.
        try:
            out_b = base64.b64decode(q, validate=True)
        except (binascii.Error, ValueError):
            out_b = b"\xff\xfe\x80\x81"
        else:
            if path.endswith("-safe/"):
                try:
                    out_b = html.escape(
                        out_b.decode("utf-8")).encode("utf-8")
                except UnicodeDecodeError:
                    out_b = b"\xff\xfe\x80\x81"
        body = out_b
    elif path.startswith("/decode/level1"):
        try:
            out = base64.b64decode(q, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            out = "Decode Error"
        if path.endswith("-safe/"):
            out = html.escape(out)
        body = f"<html><body><div>{out}</div></body></html>"
    elif path.startswith("/decode/level4"):
        try:
            raw = base64.b64decode(q, validate=True)
            out = base64.b64decode(raw, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            out = "Decode Error"
        if path.endswith("-safe/"):
            out = html.escape(out)
        body = f"<html><body><div>{out}</div></body></html>"
    elif path.startswith("/edgefilter/level2"):
        filtered = _TAG_RE.sub("", q)
        if path.endswith("-safe/"):
            filtered = html.escape(filtered)
        body = ("<html><head></head><body><h1>Edge Filter Level 2"
                "</h1><div>" + filtered + "</div></body></html>")
    elif path.startswith("/eventhandler/level3"):
        filtered = _EVENT_DENY3.sub(
            "", q.replace("<", "").replace(">", ""))
        if path.endswith("-safe/"):
            body = html.escape(
                f"<div {filtered}>Event Handler Test :: {filtered}</div>",
                quote=True)
        else:
            body = f"<div {filtered}>Event Handler Test :: {filtered}</div>"
    elif path.startswith("/eventhandler/level5"):
        filtered = _EVENT_DENY5.sub(
            "", q.replace("<", "").replace(">", ""))
        if path.endswith("-safe/"):
            body = html.escape(
                f"<div {filtered}>Event Handler Test :: {filtered}</div>",
                quote=True)
        else:
            body = f"<div {filtered}>Event Handler Test :: {filtered}</div>"
    elif path == "/cspbypass/level6/":
        headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src *")
        body = f"<html><body><h1>CSP</h1><div>{q}</div></body></html>"
    elif path == "/cspbypass/level6-safe/":
        headers["Content-Security-Policy"] = "script-src 'none'"
        body = f"<html><body><h1>CSP</h1><div>{html.escape(q)}</div></body></html>"
    elif path == "/callback/level1/":
        headers["Content-Type"] = "application/javascript"
        body = (f"/**/ typeof {q} === 'function' && "
                f"{q}({{\"data\":\"test\"}})")
    elif path == "/callback/level1-filtered/":
        headers["Content-Type"] = "application/javascript"
        filtered = re.sub(r"[^A-Za-z0-9_.`/]", "", q)
        body = (f"/**/ typeof {filtered} === 'function' && "
                f"{filtered}({{\"data\":\"test\"}})")
    elif path == "/callback/level1-filtered-safe/":
        headers["Content-Type"] = "application/javascript"
        filtered = re.sub(r"[^A-Za-z0-9_.]", "", q)
        body = (f"/**/ typeof {filtered} === 'function' && "
                f"{filtered}({{\"data\":\"test\"}})")
    elif path == "/callback/level1-safe/":
        headers["Content-Type"] = "application/javascript"
        body = "var x = " + json.dumps(q) + ";"
    elif path.startswith("/hpp/level1"):
        pairs = [v for k, v in parse_qsl(
            raw_query, keep_blank_values=True) if k == "query"]
        if not pairs:
            body = "<html><body>no query</body></html>"
        elif "<" in pairs[-1] or ">" in pairs[-1]:
            status = 403
            body = "<html><body>Blocked</body></html>"
        else:
            out = pairs[0]
            if path.endswith("-safe/"):
                out = html.escape(out)
            body = f"<html><body>{out}</body></html>"
    elif path.startswith("/quotes/level2"):
        filtered = q.replace("'", "").replace('"', "")
        if path.endswith("-safe/"):
            filtered = html.escape(filtered)
        body = f"<html><body><script>var msg = '{filtered}';</script></body></html>"
    elif path.startswith("/encodingedge/level4"):
        out = _encode_first_n(q)
        if path.endswith("-safe/"):
            out = html.escape(out)
        body = f"<html><body><div>{out}</div></body></html>"
    elif path.startswith("/basic/level7"):
        filtered = _QUOTE_PAREN_RE.sub("", q).replace("`", "")
        out = html.escape(filtered) if path.endswith("-safe/") else filtered
        body = f"<html><body>{out}</body></html>"
    elif path.startswith("/commentinj/level5"):
        filtered = q.replace("-->", "")
        if path.endswith("-safe/"):
            filtered = html.escape(filtered)
        body = f"<html><body><!-- {filtered} --><p>ok</p></body></html>"
    elif path.startswith("/waf-facade/level2"):
        window = q[:100]
        if re.search(r"<|>|script|\bon\w+=|<|>", window, re.I):
            status = 403
            body = "<html><body>AWS WAF blocked</body></html>"
        else:
            out = html.escape(q) if path.endswith("-safe/") else q
            body = f"<html><body><div>{out}</div></body></html>"
    else:
        status = 404
        body = "<html><body>not found</body></html>"
    return status, headers, body


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path.startswith("/callback/"):
            params = dict(params)
            params["query"] = params.get("callback") or [""]
        status, headers, body = _route(
            parsed.path, parsed.query, params)
        data = body if isinstance(body, bytes) else body.encode("utf-8")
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


def _scan_async(url: str, params: dict | None = None,
                entry_pairs=None, max_payloads: int = 12,
                max_transforms: int = 4):
    sc = AsyncScanner(
        max_concurrent=4, per_host_delay=0.0, jitter=0.0, timeout=8,
        advanced_layers=True, dom_engine="off",
        max_payloads=max_payloads, max_transforms=max_transforms)
    if entry_pairs is not None:
        sc._entry_url_pairs = entry_pairs

    async def _run():
        return [f async for f in sc.scan(
            url, "GET", params or {}, {})]

    return asyncio.run(_run())


def _query_hits(findings, param="query"):
    return [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == param]


@pytest.mark.parametrize("path", [
    "/jf/level1/",
    "/nonce/level3/",
    "/unicode/level2/",
    "/realworld-encoding/level1/",
    "/realworld-encoding/level3/",
    "/realworld-encoding/level4/",
    "/decode/level1/",
    "/decode/level4/",
    "/decode-binary/level1/",
    "/edgefilter/level2/",
    "/eventhandler/level3/",
    "/eventhandler/level5/",
    "/cspbypass/level6/",
    "/quotes/level2/",
    "/encodingedge/level4/",
    "/basic/level7/",
    "/commentinj/level5/",
    "/waf-facade/level2/",
])
def test_async_l1_fallback_positive(base_url, path):
    findings = _scan_async(base_url + path, {"query": "a"})
    assert _query_hits(findings), (
        path, [(f.data.get("type"), f.data.get("param"),
                f.data.get("payload")) for f in findings])


@pytest.mark.parametrize("path", [
    "/jf/level1-safe/",
    "/nonce/level3-safe/",
    "/unicode/level2-safe/",
    "/realworld-encoding/level1-safe/",
    "/realworld-encoding/level3-safe/",
    "/realworld-encoding/level4-safe/",
    "/decode/level1-safe/",
    "/decode/level4-safe/",
    "/decode-binary/level1-safe/",
    "/edgefilter/level2-safe/",
    "/eventhandler/level3-safe/",
    "/eventhandler/level5-safe/",
    "/cspbypass/level6-safe/",
    "/quotes/level2-safe/",
    "/encodingedge/level4-safe/",
    "/basic/level7-safe/",
    "/commentinj/level5-safe/",
    "/waf-facade/level2-safe/",
])
def test_async_l1_fallback_escaped_twin_clean(base_url, path):
    findings = _scan_async(base_url + path, {"query": "a"})
    assert not _query_hits(findings), (
        path, [(f.data.get("type"), f.data.get("param"),
                f.data.get("payload")) for f in findings])


def test_async_jsonp_javascript_mime_callback_detected(base_url):
    findings = _scan_async(
        base_url + "/callback/level1-filtered/", {"callback": "a"})
    hits = _query_hits(findings, param="callback")
    assert hits, [(f.data.get("type"), f.data.get("param"))
                  for f in findings]
    assert hits[0].data.get("transform") in (
        ["jsonp_tagged_alert"], ["jsonp_paren_alert"])


def test_async_jsonp_javascript_mime_safe_twin_clean(base_url):
    findings = _scan_async(
        base_url + "/callback/level1-safe/", {"callback": "a"})
    assert not _query_hits(findings, param="callback")


def test_async_jsonp_filtered_safe_twin_clean(base_url):
    findings = _scan_async(
        base_url + "/callback/level1-filtered-safe/",
        {"callback": "a"})
    assert not _query_hits(findings, param="callback")


def test_async_hpp_first_wins_detected(base_url):
    findings = _scan_async(
        base_url + "/hpp/level1/", {"query": "a"},
        entry_pairs=[("query", "safe"), ("query", "a")])
    hits = _query_hits(findings)
    assert hits, [(f.data.get("type"), f.data.get("param"),
                   f.data.get("payload")) for f in findings]
    assert "hpp_first_wins" in (hits[0].data.get("transform") or [])


def test_async_hpp_first_wins_escaped_twin_clean(base_url):
    findings = _scan_async(
        base_url + "/hpp/level1-safe/", {"query": "a"},
        entry_pairs=[("query", "safe"), ("query", "a")])
    assert not _query_hits(findings)


def test_async_jf_uses_letter_free_payload(base_url):
    findings = _scan_async(base_url + "/jf/level1/", {"query": "a"})
    hits = _query_hits(findings)
    assert hits
    assert "letter_stripped_jsfuck" in (hits[0].data.get("transform") or [])
    assert not any(ch.isalpha() for ch in hits[0].data.get("payload", ""))


def test_async_nonce_level3_uses_self_external_script(base_url):
    findings = _scan_async(
        base_url + "/nonce/level3/", {"query": "/"})
    hits = _query_hits(findings)
    assert hits
    assert hits[0].data.get("context") == "external_script"
    assert '<script src="/' in hits[0].data.get("payload", "")


def test_async_binary_decode_endpoint_does_not_abort_probe(base_url):
    """Non-UTF-8 body on the plain marker probe must not silently skip the
    parameter (real XSSMaze decode-level1). The Base64 fallback chain must
    still run and confirm the bare decoded fragment."""
    findings = _scan_async(
        base_url + "/decode-binary/level1/", {"query": "a"})
    hits = _query_hits(findings)
    assert hits, [(f.data.get("type"), f.data.get("param"))
                  for f in findings]
    assert "b64_encode" in (hits[0].data.get("transform") or [])
