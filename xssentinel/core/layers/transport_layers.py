"""Transport-injection advanced layers: header, URL path, cookie, error
page.  (Phase 39 split: moved verbatim from advanced_layers.py.)"""
from __future__ import annotations

import secrets

from .. import header_xss as header_mod
from .. import path_xss as path_mod
from .. import cookie_xss as cookie_mod
from .. import error_xss as error_mod

from .common import _make_finding
from ..stealth import marker as _stem_marker

def _scan_header_xss(scanner, req, url: str,
                     probe_url: str | None = None) -> None:
    """Inject payloads via HTTP headers (User-Agent, Referer, XFF, ...)."""
    # Phase 20-3: record L8 header XSS layer.
    request_url = probe_url or url
    scanner.coverage.touch_layer(url, "L8_header", "GET",
                                 detail="probe injectable headers")
    try:
        # Phase 171: probe the WHOLE declared list.  The former
        # ``INJECTABLE_HEADERS[:6]`` was the *only* break point on Juice
        # Shop's HTTP-Header XSS challenge -- build/routes/saveLoginIp.js:55
        # reads ``req.headers['true-client-ip']``, which is entry SEVEN, so
        # that header was never sent and a hand-confirmed real finding was
        # unreachable (Phase 170c measured 39 requests / 0 findings there).
        #
        # The cost is bounded by the ``break`` below: the loop stops at the
        # first confirmed header, so only endpoints that reflect NONE of the
        # headers pay for all of them.  Measured when this landed (186 cases):
        # 12694 -> 15244 requests (+20.1%), verdicts unchanged.  At that time
        # it was an UPPER bound -- no case confirmed a header, so none of them
        # got the early-exit discount; Phase 172 added one that does
        # (pos-hdr-01: TP in 42 requests via the 7th header, against 53 for its
        # safe twin), so the ledger now measures both sides.  A real target
        # that reflects a header costs +2 (Juice Shop's saveLoginIp).
        #
        # Phase 260: per header, first send the cheap executable-svg probe.
        # Only when its token is actually reflected do we try the context
        # break-outs (comment close, attribute close, JS string) from
        # ``header_xss.header_payloads()``.  Non-reflecting headers still
        # cost exactly one request each; reflecting-but-inert contexts are
        # where the old single-payload probe stopped at "not confirmed".
        from .. import verifier
        for header in header_mod.INJECTABLE_HEADERS:
            token = "xsshd_" + secrets.token_hex(3)
            payload = f"<svg/onload=alert('{token}')>"
            try:
                # Most requester implementations accept headers kwarg.
                resp = req.get(request_url, headers={header: payload})
                scanner._bump()
                scanner.coverage.record_request(url, "GET")
            except Exception:
                continue
            text = resp.text or ""
            result = header_mod.analyze_response(text, header, token)
            if not result["reflected"]:
                continue
            # Confirm the payload is in an executable context (not just the
            # token echoed as escaped text).
            v = verifier.verify_semantic(text, token,
                                         response_headers=dict(resp.headers))
            if not v["confirmed"]:
                found_payload = ""
                for tmpl in header_mod.header_payloads():
                    if "alert(1)" not in tmpl:
                        continue
                    candidate = tmpl.replace(
                        "alert(1)", f"alert('{token}')")
                    if candidate == payload:
                        continue
                    try:
                        cand_resp = req.get(
                            request_url, headers={header: candidate})
                        scanner._bump()
                        scanner.coverage.record_request(url, "GET")
                    except Exception:
                        continue
                    cand_text = cand_resp.text or ""
                    if token not in cand_text:
                        continue
                    cand_v = verifier.verify_semantic(
                        cand_text, token,
                        response_headers=dict(cand_resp.headers))
                    if not cand_v["confirmed"]:
                        continue
                    found_payload = candidate
                    payload = candidate
                    resp = cand_resp
                    text = cand_text
                    v = cand_v
                    break
                if not found_payload:
                    continue
            curl_poc = header_mod.build_poc_curl(
                request_url, header, payload)
            html_poc = header_mod.build_poc_html(
                request_url, header, payload)
            scanner._add(_make_finding(
                url=url, method="GET", param=f"(header:{header})",
                payload=payload,
                context=result.get("context_hint", "html_element"),
                severity="high",
                ftype="header_xss",
                evidence=(
                    f"payload reflected from {header} header: {v['detail']}"
                ),
                poc_curl=curl_poc,
                poc_html=html_poc,
                header=header,
            ))
            scanner.coverage.record_finding(url, "GET")
            if scanner.verbose:
                print(f"    [+] Header XSS via {header}")
            break  # one header finding per URL is enough
    except Exception as e:
        if scanner.verbose:
            print(f"    [!] header layer error: {e}")


def _scan_path_xss(scanner, req, url: str) -> None:
    """Inject payloads via URL path segments."""
    # Phase 20-3: record L8 path XSS layer.
    scanner.coverage.touch_layer(url, "L8_path", "GET",
                                 detail="probe URL path segment")
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if not parsed.path or parsed.path == "/":
            return  # nothing to inject into
        token = "xspath_" + secrets.token_hex(3)
        # Phase 109: use the module's PATH-SAFE payloads and its URL
        # builder.  The previous inline payload was
        # "<svg/onload=alert('token')>" -- it contains a SLASH, and it was
        # concatenated into the path raw, so it arrived as TWO segments
        # ("<svg" + "onload=...") and no target that echoes a single
        # segment could ever reflect it.  build_test_url() percent-encodes
        # with safe="" (so "/" becomes %2F) exactly like a browser.
        segment = parsed.path.rstrip("/").rsplit("/", 1)[-1] or "x"
        last_url = None
        last_text = ""
        last_resp = None
        for tmpl in path_mod.path_payloads():
            if tmpl == "xssentinel":
                continue  # bare marker: reflection-only, cannot fire
            payload = tmpl.replace("alert(1)", f"alert('{token}')")
            if token not in payload:
                payload = payload + token
            test_url = path_mod.build_test_url(url, segment, payload)
            if not test_url:
                continue
            try:
                resp = req.get(test_url)
                scanner._bump()
                scanner.coverage.record_request(url, "GET")
            except Exception:
                continue
            text = resp.text or ""
            last_url, last_text, last_resp = test_url, text, resp
            if not path_mod.analyze_response(text, token)["reflected"]:
                continue
            from .. import verifier
            v = verifier.verify_semantic(text, token,
                                         response_headers=dict(resp.headers))
            if v["confirmed"]:
                break
        else:
            return
        if last_resp is None or token not in (last_text or ""):
            return
        result = path_mod.analyze_response(last_text, token)
        test_url = last_url
        text = last_text
        resp = last_resp
        from .. import verifier
        v = verifier.verify_semantic(text, token,
                                     response_headers=dict(resp.headers))
        if not v["confirmed"]:
            return
        curl_poc = path_mod.build_poc_curl(test_url)
        link_poc = path_mod.build_poc_link(test_url)
        scanner._add(_make_finding(
            url=test_url, method="GET", param="(path)",
            payload=payload,
            context=result.get("context", "html_element"),
            severity="high",
            ftype="path_xss",
            evidence=f"path segment reflected: {v['detail']}",
            poc_curl=curl_poc,
            poc_html=link_poc,
        ))
        scanner.coverage.record_finding(url, "GET")
        if scanner.verbose:
            print("    [+] Path XSS via URL segment")
    except Exception as e:
        if scanner.verbose:
            print(f"    [!] path layer error: {e}")


def _scan_cookie_xss(scanner, req, url: str) -> None:
    """Inject payloads via cookie values."""
    # Phase 20-3: record L8 cookie XSS layer.
    scanner.coverage.touch_layer(url, "L8_cookie", "GET",
                                 detail="probe injectable cookies")
    try:
        # Phase 268: probe 8 common names (adds uid/next after the original
        # theme/lang/user/pref/session five -- XSSMaze cookiectx-level2
        # uses uid and level3 uses next as the cookie-delivered reflection).
        for cookie_name in cookie_mod.candidate_cookies()[:8]:
            token = "xsck_" + secrets.token_hex(3)
            marker_payload = f"<svg/onload=alert('{token}')>"
            try:
                resp = req.get(url, headers={"Cookie": f"{cookie_name}={marker_payload}"})
                scanner._bump()
                scanner.coverage.record_request(url, "GET")
            except Exception:
                continue
            text = resp.text or ""
            result = cookie_mod.analyze_response(text, token)
            if not result["reflected"]:
                continue
            # Phase 178c: a reflected cookie name earns the FULL payload
            # list, not the single svg shape.  Cookie values routinely
            # land inside JS strings (theme/lang/ui prefs), where markup
            # shapes are inert -- the sandbox correctly calls the mangled
            # block a syntax error -- and the one shape that works there
            # (`';alert(TOK);//`) was never sent.  Range3 /mypage:
            # reflected on every probe, 0 findings.
            from .. import verifier as _verifier
            for shape in cookie_mod.cookie_payloads():
                if "alert(1)" not in shape:
                    continue
                payload = shape.replace("alert(1)", f"alert('{token}')")
                try:
                    resp = req.get(url, headers={"Cookie": f"{cookie_name}={payload}"})
                    scanner._bump()
                    scanner.coverage.record_request(url, "GET")
                except Exception:
                    continue
                text = resp.text or ""
                if token not in text:
                    continue
                v = _verifier.verify_semantic(
                    text, token, response_headers=dict(resp.headers))
                if not v["confirmed"]:
                    continue
                curl_poc = cookie_mod.build_poc_curl(url, cookie_name, payload)
                html_poc = cookie_mod.build_poc_html(url, cookie_name, payload)
                scanner._add(_make_finding(
                    url=url, method="GET", param=f"(cookie:{cookie_name})",
                    payload=payload,
                    context=v.get("context") or result.get("context", "html_element"),
                    severity="high",
                    ftype="cookie_xss",
                    evidence=(
                        f"payload reflected from cookie {cookie_name}: {v['detail']}"
                    ),
                    poc_curl=curl_poc,
                    poc_html=html_poc,
                    cookie=cookie_name,
                ))
                scanner.coverage.record_finding(url, "GET")
                if scanner.verbose:
                    print(f"    [+] Cookie XSS via {cookie_name}")
                break
            else:
                continue
            break  # one cookie finding per URL is enough
    except Exception as e:
        if scanner.verbose:
            print(f"    [!] cookie layer error: {e}")


def _scan_error_xss(scanner, req, url: str) -> None:
    """Inject payloads to trigger error pages (404/500) that reflect input."""
    # Phase 20-3: record L8 error page XSS layer.
    scanner.coverage.touch_layer(url, "L8_error_page", "GET",
                                 detail="probe error-page reflection")
    try:
        # One error-page finding per host is enough -- the error page is
        # the same regardless of which endpoint triggered the 404 probe.
        # Phase 217: ATOMIC host claim, not a scan of scanner.findings.
        # The old check-then-emit raced on the append happening after the
        # check: an instant _add kept the window microscopic, but the
        # Phase 217 headless-confirmation mirror runs a ~1-2s browser
        # replay INSIDE _add -- measured, same tree, same target: the
        # widened window let concurrent endpoint scans emit 3 per-host
        # findings where the pre-mirror tree stably emitted 1.  The claim
        # also makes the contract monotone: one attempt per host, no
        # retry-via-another-endpoint after a failed probe (the 404 handler
        # is host-global, so a retry could only repeat the same answer).
        from urllib.parse import urlparse
        host_key = urlparse(url).netloc
        claimed = getattr(scanner, "_error_page_hosts", None)
        if claimed is None:
            claimed = set()
            scanner._error_page_hosts = claimed
        with scanner._lock:
            if host_key in claimed:
                return
            claimed.add(host_key)

        token = _stem_marker("xserr_") + secrets.token_hex(3)
        payload = f"<svg/onload=alert('{token}')>"
        from urllib.parse import urlunparse, quote
        parsed = urlparse(url)
        # Probe TWO error-page vectors:
        #   1. Append to the existing path (catches apps whose router
        #      falls through to a 404 handler for unknown sub-paths).
        #   2. A root-level non-existent path (catches apps whose router
        #      matches known path prefixes like /echo and returns 200 for
        #      /echo/<anything> -- the root probe avoids that false match).
        err_paths = [
            parsed.path.rstrip("/") + "/" + quote(payload, safe=""),
            "/__xssentinel_err__/" + quote(payload, safe=""),
        ]
        for err_path in err_paths:
            err_url = urlunparse((parsed.scheme, parsed.netloc, err_path,
                                  parsed.params, parsed.query, ""))
            try:
                resp = req.get(err_url)
                scanner._bump()
                scanner.coverage.record_request(url, "GET")
            except Exception:
                continue
            text = resp.text or ""
            result = error_mod.analyze_response(text, token,
                                                status_code=getattr(resp, "status_code", None))
            if not result["reflected"] or not result.get("is_error_page"):
                continue
            from .. import verifier
            v = verifier.verify_semantic(text, token,
                                         response_headers=dict(resp.headers))
            if not v["confirmed"]:
                continue
            curl_poc = error_mod.build_poc_curl(err_url)
            link_poc = error_mod.build_poc_link(err_url)
            scanner._add(_make_finding(
                url=err_url, method="GET", param="(error_path)",
                payload=payload,
                context=result.get("context", "html_element"),
                severity="high",
                ftype="error_page_xss",
                evidence=(
                    f"error page ({getattr(resp, 'status_code', '?')}) "
                    f"reflects payload: {v['detail']}"
                ),
                poc_curl=curl_poc,
                poc_html=link_poc,
                status_code=getattr(resp, "status_code", None),
            ))
            scanner.coverage.record_finding(url, "GET")
            if scanner.verbose:
                print(f"    [+] Error page XSS ({getattr(resp, 'status_code', '?')})")
            break  # one error-page finding per host is enough
    except Exception as e:
        if scanner.verbose:
            print(f"    [!] error layer error: {e}")


# =============================================================================
# Parameter-level layers
# =============================================================================

