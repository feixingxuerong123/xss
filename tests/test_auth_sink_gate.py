# -*- coding: utf-8 -*-
"""Phase 239: the auth-aware acceptance gate, fulfilled on a fixture.

Juice Shop 20.2.0 turned out to have NO confirmable object for the
acceptance gate ("a post-login sink confirmed browser-executed"): the
review message AND author are both Angular-sanitized (measured -- escaped
text in the DOM, zero live iframes), and the only execution point is the
admin users table, which the scanner will not report by design (a
pre-seeded stored payload is not attributable; Phase 238).

So the gate is fulfilled on a fixture that models the shape exactly:
a page whose reflective sink renders ONLY when localStorage carries the
session token.  The scanner, seeded via the Phase 237 bridge
(--login-token + --browser-local-storage), must confirm the sink
browser-executed; WITHOUT the seed the same page renders the anonymous
view (no sink) and the scan must produce no dom_dynamic finding.  Both
arms go through the CLI subprocess -- the same path the matrix scores.

Run: C:/Python39/python.exe -m pytest tests/test_auth_sink_gate.py -q
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_PAGE = (b"<html><head><title>authsink</title></head><body>"
         b"<div id='o'></div><script>"
         b"var msg = new URLSearchParams(location.search).get('q') || '';"
         b"if (window.localStorage.getItem('token') === 'SESS-TOKEN') {"
         b"document.getElementById('o').innerHTML = msg;"
         b"}"
         b"</script></body></html>")


def _start_fixture():
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = _PAGE
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    holder, ready = {}, threading.Event()

    def _run():
        holder["p"] = srv.server_address[1]
        ready.set()
        srv.serve_forever()

    threading.Thread(target=_run, daemon=True).start()
    assert ready.wait(10)
    return srv, holder


def _scan(url: str, token: str | None, out_name: str,
          engine: str = "sync") -> dict:
    out = os.path.join(ROOT, "dev", "_js_out", out_name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if os.path.exists(out):
        os.remove(out)
    cmd = [sys.executable, "-m", "xssentinel", "-u", url, "--headless",
           "--progress", "none", "--log-level", "error",
           "-f", "json", "-o", out]
    if engine == "async":
        cmd += ["--async", "--threads", "2"]
    if token:
        cmd += ["--login-token", token,
                "--browser-local-storage", "token=SESS-TOKEN"]
    env = dict(os.environ, NO_PROXY="127.0.0.1,localhost")
    subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                   encoding="utf-8", errors="replace", timeout=600, env=env)
    with open(out, encoding="utf-8") as f:
        return json.load(f)


def _dom_dynamic(data: dict) -> list:
    return [f for f in (data.get("findings") or [])
            if f.get("type") == "dom_dynamic"]


@pytest.mark.skipif(
    os.environ.get("XSSENTINEL_AUTH_SINK_GATE") != "1",
    reason="two CLI scans (~1 min); opt in with XSSENTINEL_AUTH_SINK_GATE=1")
class TestAuthSinkGate:
    @pytest.mark.parametrize("engine", ["sync", "async"])
    def test_seeded_scan_confirms_the_post_login_sink(self, engine):
        srv, holder = _start_fixture()
        try:
            base = f"http://127.0.0.1:{holder['p']}"
            url = base + "/sink?q=<img src=x onerror=alert('GATE238')>"
            data = _scan(url, "SESS-TOKEN", f"p239_seeded_{engine}.json",
                         engine=engine)
            dd = _dom_dynamic(data)
            assert dd, ("the seeded scan produced no dom_dynamic finding "
                        "-- the post-login sink was not reached")
            assert any(
                f.get("evidence_class") == "browser-executed" for f in dd), \
                ("dom_dynamic present but not browser-executed: "
                 f"{[f.get('evidence_class') for f in dd]}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_unseeded_scan_stays_silent_on_dom_dynamic(self):
        """Counter-proof: without the seed the page renders the anonymous
        view (no sink) -- no dom_dynamic finding.  The seed is what opens
        the gate; without it this is a plain FN, exactly the Phase 236
        hole."""
        srv, holder = _start_fixture()
        try:
            base = f"http://127.0.0.1:{holder['p']}"
            url = base + "/sink?q=<img src=x onerror=alert('GATE238')>"
            data = _scan(url, None, "p239_unseeded.json")
            assert _dom_dynamic(data) == [], (
                "unseeded scan produced a dom_dynamic finding -- the sink "
                "rendered without the session, so the fixture does not "
                "model a post-login shape")
        finally:
            srv.shutdown()
            srv.server_close()
