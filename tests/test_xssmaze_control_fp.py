# -*- coding: utf-8 -*-
"""XSSMaze control-endpoint false-positive regression gate (Phase 258).

The third-party XSSMaze benchmark counted 13 control endpoints as false
positives on ``--reach server``.  Four of them are JSON/text responses where
this project intentionally keeps a low ``reflected`` hint (a scoring-calibre
difference, documented in README).  The other nine were real defects:

  * 302 redirects to ``/`` were followed, and the landing page's DOM /
    framework / postMessage / WebSocket / Trusted-Types findings were
    attributed to the redirect control's URL;
  * ``script-src 'unsafe-eval'`` was treated as a CSP bypass even when inline
    scripts were blocked; ``mutation_xss`` / ``dom_clobber`` ignored CSP;
  * generic static layers reported ``dom`` / ``websocket_xss`` /
    ``trusted_types_*`` on pages whose inline scripts cannot run;
  * ``img.src = query`` was treated as an executable DOM-XSS sink, and a
    generic ``window.addEventListener('message', ...)`` listener was
    misclassified as a WebSocket handler.

These fixtures reproduce the XSSMaze pages byte-for-byte where it matters
(HTML shape + CSP header); each test asserts no finding is attributed to the
control URL.  They are local-only and use an ephemeral port.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner


def _q(query: str, name: str = "query", default: str = "") -> str:
    return (parse_qs(query).get(name) or [default])[0]


class _ControlHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep pytest output quiet
        pass

    def _send(self, status: int, headers: dict, body: str):
        data = body.encode("utf-8")
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        path, query = parsed.path, parsed.query

        # --- XSSMaze /redirect/level1..4: 302 Location: / ---------------
        if path.startswith("/redirect/level"):
            self._send(302, {"Location": "/"}, "")
            return

        if path == "/":
            self._send(200, {"Content-Type": "text/html; charset=utf-8"}, """<!doctype html>
<html><body><div id="search"></div>
<p>landing page with the same shapes as XSSMaze's index</p>
<script>
localStorage.getItem('theme');
document.getElementById('search').innerHTML = location.hash;
window.addEventListener('message', function(e) {
  document.body.innerHTML += '<div>' + e.data + '</div>';
});
</script></body></html>""")
            return

        if path == "/csp/level3/":
            q = _q(query)
            self._send(200, {
                "Content-Type": "text/html",
                "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-eval'",
            }, f"""<html><head></head><body>
  <h1>CSP Level 3</h1>
  <script>
    eval('var userInput = "{q}"; document.write(userInput);')
  </script>
  </body></html>""")
            return

        if path == "/csp/level4/":
            q = _q(query)
            self._send(200, {
                "Content-Type": "text/html",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'",
            }, f"""<html><head></head><body>
  <h1>CSP Level 4</h1>
  <iframe src="data:text/html,<script>parent.postMessage('{q}','*')</script>"></iframe>
  <script>
    window.addEventListener('message', function(e) {{
      document.body.innerHTML += '<div>' + e.data + '</div>';
    }});
  </script>
  </body></html>""")
            return

        if path == "/cspbypass/level3/":
            q = _q(query)
            self._send(200, {
                "Content-Type": "text/html",
                "Content-Security-Policy":
                    "default-src 'self'; script-src 'self' 'unsafe-eval'",
            }, f"""<html><head></head><body>
  <h1>CSP Bypass Level 3</h1>
  <script>
    var data = "{q}";
    eval('document.write(data)');
  </script>
  </body></html>""")
            return

        if path == "/dom/level10/":
            self._send(200, {"Content-Type": "text/html"}, """<html><head></head><body>
  <img id='image'>
  <script>
      const urlParams = new URL(location.href).searchParams;
      const query = urlParams.get('query');
      document.getElementById('image').src = query
  </script>
  </body></html>""")
            return

        if path == "/nonce/level2/":
            q = _q(query)
            nonce = "f6a11c61f9e5976517d0968b45050c28"
            self._send(200, {
                "Content-Type": "text/html",
                "Content-Security-Policy":
                    f"script-src 'nonce-{nonce}' 'unsafe-hashes'",
            }, f"""<html><head></head><body>
  <h1>Nonce Bypass XSS Level 2</h1>
  <button onclick="handle('{q}')">Click me</button>
  <script nonce="{nonce}">
    function handle(x) {{ document.title = x; }}
  </script>
  </body></html>""")
            return

        # Non-control JSON/text shapes: the low reflected hint stays.
        if path == "/json/level2/":
            q = _q(query)
            self._send(200, {"Content-Type": "application/json"},
                       '{"html_content": "<div>%s</div>", "escaped": false}' % q)
            return
        if path == "/realworld/level6/":
            q = _q(query)
            self._send(200, {"Content-Type": "text/plain"},
                       "<html><body>%s</body></html>" % q)
            return

        self._send(404, {"Content-Type": "text/plain"}, "not found")


@pytest.fixture(scope="module")
def base_url():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ControlHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _scan(base_url: str, path: str, params: dict | None = None):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=6, max_transforms=4,
                 threads=1)
    sc.scan_endpoint(base_url + path, "GET", params or {}, {})
    return sc.findings


@pytest.mark.parametrize("path,params", [
    ("/csp/level3/", {"query": "a"}),
    ("/csp/level4/", {"query": "a"}),
    ("/cspbypass/level3/", {"query": "a"}),
    ("/dom/level10/", {"query": "a"}),
    ("/nonce/level2/", {"query": "a"}),
    ("/redirect/level1/", {"query": "/"}),
    ("/redirect/level2/", {"query": "/"}),
    ("/redirect/level3/", {"query": "/"}),
    ("/redirect/level4/", {"query": "/"}),
])
def test_xssmaze_non_xss_controls_report_nothing(base_url, path, params):
    findings = _scan(base_url, path, params)
    summary = [(f.data.get("type"), f.data.get("severity"),
                f.data.get("url"), f.data.get("param")) for f in findings]
    assert not summary, f"{path} produced control false positives: {summary}"


def test_json_and_plain_controls_keep_the_documented_low_hint(base_url):
    """The content-type controls are a declared calibre difference, not FP noise."""
    json_findings = _scan(base_url, "/json/level2/", {"query": "a"})
    assert any(f.data.get("type") == "reflected"
               and f.data.get("severity") == "low" for f in json_findings), \
        [(f.data.get("type"), f.data.get("severity")) for f in json_findings]
    plain_findings = _scan(base_url, "/realworld/level6/", {"query": "a"})
    assert any(f.data.get("type") == "reflected"
               and f.data.get("severity") == "low" for f in plain_findings)


def test_async_scanner_has_the_same_control_clean_sheet(base_url):
    """Sync/async parity for redirect attribution + CSP-inert page layers."""
    import asyncio
    from xssentinel.core.async_scanner import AsyncScanner

    async def run(path, params):
        sc = AsyncScanner(max_concurrent=2, max_payloads=6, max_transforms=4,
                          advanced_layers=True, dom_engine="off",
                          per_host_delay=0, jitter=0)
        out = []
        async for f in sc.scan(base_url + path, "GET", params=params):
            out.append((f.data.get("type"), f.data.get("severity"),
                        f.data.get("url")))
        return out

    for path, params in [("/csp/level4/", {"query": "a"}),
                         ("/redirect/level1/", {"query": "/"}),
                         ("/dom/level10/", {"query": "a"})]:
        out = asyncio.run(run(path, params))
        assert not out, f"async {path} produced control false positives: {out}"
