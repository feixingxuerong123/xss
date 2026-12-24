# -*- coding: utf-8 -*-
"""Phase 266: <noscript> raw-text breakout and surviving bare event attrs.

XSSMaze ``noscript-level1/3/4`` reflect inside a ``<noscript>`` body, which a
scripting-enabled browser parses as raw text: injections are inert until a
``</noscript>`` closing tag appears.  ``level3`` strips only the exact
lowercase ``</noscript>`` once, so the breakout uses uppercase ``</NOSCRIPT>``.

XSSMaze ``eventhandler-xss-level3/4/5`` strip angle brackets and reflect
``<div REFLECTION>``.  Levels 3/4 remove common handler names but leave others
(``ondblclick``/``onpointerover``); level5 removes a long denylist in one pass,
so ``ononclickclick`` rejoins into a live ``onclick``.
"""
from __future__ import annotations

import html
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xssentinel.core import reflection_profile as rp
from xssentinel.core.requester import Requester
from xssentinel.core.scanner import Scanner

_EVENT_DENY = {
    3: r"on(error|load|click|mouseover|focus|blur|keypress)",
    4: (r"on(error|load|click|mouseover|focus|blur|keypress|"
        r"animation(start|end|iteration)|drag(start|end|over|leave))"),
    5: (r"on(afterprint|afterscriptexecute|animation(cancel|end|iteration|start)|"
        r"auxclick|before(copy|cut|input|unload)|blur|cancel|canplay|"
        r"canplaythrough|change|click|close|contextmenu|copy|cuechange|cut|"
        r"dblclick|drag(start|end|over|leave)|drop|durationchange|ended|error|"
        r"focus(in|out)?|fullscreenchange|hashchange|input|invalid|keydown|"
        r"keypress|keyup|load(start|ed(data|metadata)?)?|message|mousedown|"
        r"mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|pagehide|"
        r"pageshow|paste|pause|play(ing)?|pointer(cancel|down|enter|leave|move|"
        r"out|over|up)|progress|ratechange|reset|resize|scroll|sought|seeking|"
        r"select(start|end|ionchange)?|show|submit|suspend|timeupdate|toggle|"
        r"touch(end|move|start)|transition(cancel|end|run|start)|"
        r"unhandledrejection|unload|volumechange|waiting|wheel|"
        r"webkit(animation(start|end|iteration)|mouse(force(willbegin|changed|"
        r"down|up)|playbacktargetavailabilitychanged)|presentationmodechanged|"
        r"fullscreenchange|willrevealbottom|transitionend))"),
}


def _event_html(level: int, query: str) -> str:
    q = query.replace("<", "").replace(">", "")
    if level in _EVENT_DENY:
        q = re.sub(_EVENT_DENY[level], "", q, flags=re.IGNORECASE)
    if level == 4:
        q = re.sub(r"javascript:", "", q, flags=re.IGNORECASE)
    return f"<div {q}>Event Handler Test :: {q}</div>"


def _filtered_noscript(level: int, query: str) -> str:
    if level == 3:
        return query.replace("<noscript>", "").replace("</noscript>", "")
    return query


def _noscript_html(level: int, query: str, safe: bool = False) -> str:
    q = _filtered_noscript(level, query)
    if safe:
        q = html.escape(q, quote=True)
    if level == 4:
        return (f"<noscript><meta http-equiv='refresh' "
                f"content='0;url={q}'></noscript>")
    return f"<noscript>{q}</noscript>"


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
        parsed = urlsplit(self.path)
        path = parsed.path
        q = (parse_qs(parsed.query, keep_blank_values=True)
             .get("query") or [""])[0]
        m = re.match(r"^/noscript/level(\d)(-safe)?/$", path)
        if m:
            self._send(_noscript_html(int(m.group(1)), q,
                                      bool(m.group(2))))
            return
        m = re.match(r"^/eventhandler/level(\d)(-safe)?/$", path)
        if m:
            body = _event_html(int(m.group(1)), q)
            if m.group(2):
                body = html.escape(body, quote=True)
            self._send(body)
            return
        self._send("ok")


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


def _scan(base_url: str, path: str):
    sc = Scanner(requester=Requester(), advanced_layers=True, verbose=False,
                 dom_engine="static", max_payloads=14, max_transforms=12,
                 threads=1)
    sc.scan_target(base_url + path, method="GET",
                   params={"query": "a"}, data={}, oob_collect=False)
    return sc, sc.findings


# --- unit checks -----------------------------------------------------------

def test_noscript_profile_and_breakout_surface():
    body = "<noscript>xssm_abcd</noscript>"
    assert rp.detect_rcdata_tag(body, body.index("xssm_abcd")) == "noscript"
    assert rp.breakout_prefix("noscript") == "</NOSCRIPT>"
    profile = {"rcdata_tag": "noscript"}
    bases = [{"payload": "<img src=x onerror=alert(1)>"}]
    surfaced, tag = rp.surface_rcdata_breakouts(profile, bases)
    assert tag == "noscript"
    assert surfaced[0]["payload"] == rp.NOSCRIPT_BREAKOUT_PAYLOADS[0]
    strs, _tag2 = rp.surface_rcdata_breakout_strs(profile, ["<svg>"])
    assert strs[0] == rp.NOSCRIPT_BREAKOUT_PAYLOADS[0]


# --- integration: noscript raw-text breakout -------------------------------

@pytest.mark.parametrize("level", [1, 3, 4])
def test_noscript_levels_are_confirmed(base_url, level):
    _sc, findings = _scan(base_url, f"/noscript/level{level}/")
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("payload"))
                  for f in findings]


@pytest.mark.parametrize("level", [1, 3, 4])
def test_noscript_escaped_twins_are_clean(base_url, level):
    _sc, findings = _scan(base_url, f"/noscript/level{level}-safe/")
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]


# --- integration: bare event-attribute injection ---------------------------

@pytest.mark.parametrize("level", [3, 4, 5])
def test_eventhandler_levels_are_confirmed(base_url, level):
    _sc, findings = _scan(base_url, f"/eventhandler/level{level}/")
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits, [(f.data.get("type"), f.data.get("payload"))
                  for f in findings]


def test_eventhandler_level5_uses_denylist_rejoin(base_url):
    _sc, findings = _scan(base_url, "/eventhandler/level5/")
    hits = [f for f in findings
            if f.data.get("type") == "reflected"
            and f.data.get("param") == "query"]
    assert hits
    assert "denylist_rejoin" in (hits[0].data.get("transform") or [])


def test_eventhandler_level5_escaped_twin_is_clean(base_url):
    _sc, findings = _scan(base_url, "/eventhandler/level5-safe/")
    hits = [f for f in findings if f.data.get("param") == "query"]
    assert not hits, [(f.data.get("type"), f.data.get("payload"))
                      for f in hits]
