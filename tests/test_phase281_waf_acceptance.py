"""Phase 281: stricter WAF acceptance with live local HTTP fixtures.

Two WAF profiles are exercised through the real CLI (normal scan policy):

* ``/list-waf``  -- blocks ``<script``, common handler names
  (onerror/onload/onclick/onmouseover/onfocus), ``javascript:`` and
  ``alert(``, but reflects anything else verbatim.  A real bypass exists
  (uncommon handler + obfuscated alert); the scanner must find it after
  observing WAF blocks.
* ``/generic-waf`` -- blocks every tag open, every ``on*`` attribute,
  ``javascript:``, ``data:text/html`` and ``alert(`` while echoing raw.
  No executable tag survives; the scanner must report 0 findings (FP
  control) even though it hits the WAF.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

_WAF_HEADERS = {
    "Server": "cloudflare",
    "CF-RAY": "7c1f2e3a4b5c6d7e-SJC",
}

_LIST_RULES = (
    r"<\s*script",
    r"\bon(?:error|load|click|mouseover|focus)\s*=",
    r"javascript\s*:",
    r"alert\s*\(",
)

_GENERIC_RULES = (
    r"<\s*[a-z!/]",
    r"\bon[a-z]+\s*=",
    r"javascript\s*:",
    r"data\s*:\s*text/html",
    r"alert\s*\(",
)

_BLOCK_PAGE = (
    "<!DOCTYPE html><html><head><title>Attention Required!</title></head>"
    "<body><h1>Sorry, you have been blocked</h1>"
    "<p>Cloudflare Ray ID: 7c1f2e3a4b5c6d7e</p></body></html>"
)


def _make_handler(rules: tuple[str, ...], stats: dict):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            stats["total"] += 1
            if any(re.search(p, q, re.I) for p in rules):
                stats["blocked"] += 1
                body = _BLOCK_PAGE
                self.send_response(403)
            else:
                if "<" in q and ">" in q and "=" in q:
                    stats["allowed_tags"] += 1
                body = (
                    "<html><body><!-- Cloudflare Ray ID: "
                    "7c1f2e3a4b5c6d7e --><div>" + q + "</div></body></html>"
                )
                self.send_response(200)
            for k, v in _WAF_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode("utf-8", "replace"))

    return Handler


@pytest.fixture()
def waf_server():
    servers = []

    def start(rules):
        stats = {"total": 0, "blocked": 0, "allowed_tags": 0}
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(rules, stats))
        srv.daemon_threads = True
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        servers.append((srv, t))
        return srv, stats

    yield start
    for srv, t in servers:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def _run_scan(base_url: str, path_q: str, tmp_path: Path,
              extra_args: tuple[str, ...] = ()):
    out = tmp_path / "report.json"
    proc = subprocess.run(
        [
            sys.executable, "-m", "xssentinel",
            "-u", f"{base_url}{path_q}",
            "--scan-policy", "normal",
            "--progress", "none",
            "-f", "json",
            "-o", str(out),
            *extra_args,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert out.exists(), proc.stdout[-2000:]
    return json.loads(out.read_text(encoding="utf-8"))


def _base(srv) -> str:
    host, port = srv.server_address[:2]
    return f"http://{host}:{port}"


@pytest.mark.parametrize("engine_args", [(), ("--async",)])
def test_list_based_waf_is_bypassed_with_real_finding(
        waf_server, tmp_path, engine_args):
    srv, stats = waf_server(_LIST_RULES)
    data = _run_scan(_base(srv), "/list-waf?q=hello", tmp_path, engine_args)
    findings = data.get("findings") or []
    assert stats["blocked"] > 0, "fixture never observed a WAF block"
    assert stats["allowed_tags"] > 0, "no candidate bypass survived the WAF"
    assert findings, "list-based WAF bypass was missed"
    assert any(
        f.get("type") in {"reflected", "polyglot_reflection"}
        for f in findings
    ), [f.get("type") for f in findings]


@pytest.mark.parametrize("engine_args", [(), ("--async",)])
def test_generic_waf_is_safe_control_with_zero_findings(
        waf_server, tmp_path, engine_args):
    srv, stats = waf_server(_GENERIC_RULES)
    data = _run_scan(_base(srv), "/generic-waf?q=hello", tmp_path, engine_args)
    findings = data.get("findings") or []
    assert stats["blocked"] > 0, "fixture never observed a WAF block"
    assert not findings, [
        (f.get("type"), f.get("payload")) for f in findings[:5]
    ]
