# -*- coding: utf-8 -*-
"""Phase 237: the auth-aware browser bridge -- localStorage seeding end to end.

Phase 236 measured the hole precisely: `--login-token` authenticates the
HTTP layer ("Token accepted") but never reaches the SPA frontend session
(localStorage.token = None), so the DOM engine scanned the ANONYMOUS view
and the authenticated finding count was identical to the anonymous one --
necessarily.

Two halves close it:

  * the wiring already existed (Phase 150: --browser-local-storage ->
    auth_state[2] -> Scanner.auth_local_storage -> DOMEngine init script,
    origin-scoped); Phase 237 adds the MISSING layer -- verify_headless()
    now seeds it too (a finding whose confirming page reads localStorage
    used to be confirmed against the anonymous view);
  * --login-token does NOT auto-guess a localStorage key on purpose: the
    frontend key is target-specific (Juice Shop uses "token"), and an
    auto-guess that misses is a silent FN.  The operator passes
    --browser-local-storage token=<jwt> explicitly (measured working
    against Juice Shop 20.2.0 -- navbar renders the session).

The tests here are the offline gates for both halves: a fixture page that
alerts ONLY when localStorage carries the session token, checked with and
without the seed (seed on -> confirmed; seed off -> not confirmed -- the
counter-proof that the seed is load-bearing, not decorative).
"""
from __future__ import annotations

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.conftest import SOCKETPAIR_OK, loopback_healthy  # noqa: E402

_PAGE_TMPL = (b"<html><head><title>t</title></head><body>"
              b"<script>if (window.localStorage.getItem('token') === \"T\") {"
              b"alert('SESSOK'); }</script></body></html>")


def _fixture(handler_case: dict, port_holder: dict, ready: threading.Event):
    """Tiny loopback server whose page alerts only with a seeded token."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = _PAGE_TMPL
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)

    def _run():
        port_holder["p"] = srv.server_address[1]
        ready.set()
        srv.serve_forever()

    threading.Thread(target=_run, daemon=True).start()
    return srv


@pytest.mark.skipif(not SOCKETPAIR_OK, reason="no socketpair")
class TestVerifyHeadlessSeedsLocalStorage:
    """The confirmation layer must see the session the operator wired."""

    def test_seed_makes_the_session_page_confirm(self):
        if not loopback_healthy():
            pytest.skip("loopback degraded")
        from xssentinel.core import verifier

        holder, ready = {}, threading.Event()
        srv = _fixture({}, holder, ready)
        assert ready.wait(10)
        try:
            url = f"http://127.0.0.1:{holder['p']}/authed"
            res = verifier.verify_headless(
                url, "GET", params=None, data=None, headers=None,
                token="SESSOK", timeout=15,
                auth_local_storage={"token": "T"})
            assert res.get("confirmed") is True, res
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_seed_stays_unconfirmed(self):
        """Counter-proof: without the seed the page renders anonymously and
        must NOT confirm -- the seed is load-bearing, not decorative."""
        if not loopback_healthy():
            pytest.skip("loopback degraded")
        from xssentinel.core import verifier

        holder, ready = {}, threading.Event()
        srv = _fixture({}, holder, ready)
        assert ready.wait(10)
        try:
            url = f"http://127.0.0.1:{holder['p']}/authed"
            res = verifier.verify_headless(
                url, "GET", params=None, data=None, headers=None,
                token="SESSOK", timeout=15,
                auth_local_storage=None)
            assert res.get("confirmed") is not True, res
        finally:
            srv.shutdown()
            srv.server_close()


class TestCliWiring:
    """The operator-facing switch: --browser-local-storage must reach the
    scanners' auth_local_storage (the field DOMEngine's init script reads)."""

    def test_cli_arg_reaches_scanner_construction(self, monkeypatch):
        # The chain was verified by grep in Phase 237 (args.browser_local_storage
        # -> _ls -> auth_state[2] -> Scanner(auth_local_storage=...) at
        # cli_runner.py) -- this test pins the SCANNER side of the contract:
        # the constructor parameter exists and is stored verbatim.
        from xssentinel.core.requester import Requester
        from xssentinel.core.scanner import Scanner

        sc = Scanner(requester=Requester(timeout=8), dom_engine="off",
                     auth_local_storage={"token": "JWT-VALUE"})
        assert sc.auth_local_storage == {"token": "JWT-VALUE"}

    def test_async_scanner_accepts_the_field(self):
        from xssentinel.core.async_scanner import AsyncScanner

        asc = AsyncScanner(dom_engine="off",
                           auth_local_storage={"token": "JWT-VALUE"})
        assert asc.auth_local_storage == {"token": "JWT-VALUE"}
