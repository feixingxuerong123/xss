"""Crawler methods (SPA headless crawl, hidden-param mining, BFS crawl)
as a Scanner mixin.  Phase 40 split: moved verbatim from scanner.py.
"""
from __future__ import annotations

import re
import secrets

from . import payloads  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import layer_guard
from . import param_miner
from . import form_miner
from . import js_miner
from . import document_kind as doc_kind_mod
from . import verifier  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import transform  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import csp as csp_mod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import jsonp as jsonp_mod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import mutation as mxss_mod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import dom_clobber as clobber_mod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import template as tpl_mod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import polyglot as poly_mod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import dom as dommod  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import dom_engine  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
from . import spa_crawler as spa_mod
from .findings import (Finding, _DEFAULT_TRANSFORMS, _grade_evidence,  # noqa: F401  (Mixin 运行时引用:scanner 由 Mixin 组合,静态分析看不见)
                       _norm, _proof, _safe_snippet)
from .logger import get_logger

_log = get_logger("scanner.mixins")



from .parser_utils import bs_parser as _bs_parser  # noqa: E402,F401  (Phase 40 split omission fix)


#: Confirmation-style forms we should never auto-submit while doing a
#: bounded same-page form pass.  Deliberately conservative: a scanner has
#: no business pressing "delete account" or "pay" just because a page
#: happened to render the button.
UNSAFE_FORM_ACTION_RE = re.compile(
    r"(?:log[-_]?out|sign[-_]?out|delete|remove|destroy|reset|"
    r"unsubscribe|cancel|purchase|checkout|pay(?:ment)?|transfer|"
    r"withdraw|revoke|deactivate|disable)", re.I)


def same_page_form_candidates(forms: list, raw_forms: list, url: str,
                              final_url: str, scope: str | None = None,
                              is_404=None, max_forms: int = 4) -> list:
    """Filter + dedupe parsed entry-page forms into scannable endpoints.

    Pure parity core shared by the sync and async scanners (Phase 274).
    ``is_404(action_url)`` is the only network hook: the caller pre/probes
    each off-path action and returns True when it answers 404 or errors,
    mirroring the Phase 267 rule that decoy actions are not scanned.  When
    no callback is supplied every off-path candidate is dropped.
    """
    from urllib.parse import urlparse, urlunparse

    base = urlparse(url)
    target_path = base.path.rstrip("/") or "/"
    candidates = []
    for f_url, f_method, f_params, f_data in forms:
        f_method = (f_method or "GET").upper()
        if f_method not in ("GET", "POST"):
            continue
        fu = urlparse(f_url)
        if fu.netloc != base.netloc:
            continue
        if scope and not f_url.startswith(scope):
            continue
        action_path = fu.path or "/"
        if UNSAFE_FORM_ACTION_RE.search(action_path):
            continue
        fields = list((f_params or {}).keys()) + list((f_data or {}).keys())
        if not fields:
            continue
        # Skip any form with credential/file inputs: those are login or
        # upload flows and auto-submitting them either fails or mutates
        # account state; the dedicated upload probe owns file fields.
        low_fields = {str(k).lower() for k in fields}
        if any(k in low_fields for k in (
                "password", "passwd", "pass", "pwd", "file", "upload")):
            continue
        # A form whose only inputs are hidden tokens has nothing
        # user-controlled to reflect -- skip it.
        visible = True
        for rf in raw_forms:
            rf_action = urlparse(rf.get("action") or final_url).path
            if (rf_action or "/").rstrip("/") == action_path.rstrip("/"):
                visible = any(
                    (rf_field.get("type") or "text").lower() not in (
                        "hidden", "submit", "image", "button")
                    for rf_field in (rf.get("fields") or []))
                break
        if not visible:
            continue
        same_path = (action_path.rstrip("/") or "/") == target_path
        # A form pointing at "/" from a deeper page is the site
        # home/navigation, not a write handler for this endpoint.
        if action_path in ("", "/") and target_path != "/":
            continue
        # Decoy/off-page form actions 404 on GET and are not maze
        # endpoints; scanning them produced unmatched-path 404 noise in
        # the 2026-12-25 benchmark.  A real cross-path POST handler
        # answers 405/200/302, not 404, so only 404 is discarded.
        if not same_path:
            if is_404 is None or is_404(f_url):
                continue
        candidates.append((0 if same_path else 1, f_url, f_method,
                           f_params or {}, f_data or {}))
    candidates.sort(key=lambda c: c[0])
    seen = set()
    out = []
    for _prio, f_url, f_method, f_params, f_data in candidates:
        fu = urlparse(f_url)
        key = (f_method, fu.path.rstrip("/") or "/", fu.query,
               tuple(sorted((f_params or {}).keys())),
               tuple(sorted((f_data or {}).keys())))
        if key in seen:
            continue
        seen.add(key)
        # Keep any action query string (e.g. action="/search?lang=en")
        # intact, but drop fragments: fragments are never sent.
        cleaned = urlunparse((fu.scheme, fu.netloc, fu.path or "/",
                              fu.params, fu.query, ""))
        out.append((cleaned, f_method, f_params, f_data))
        if len(out) >= max_forms:
            break
    return out


def discover_same_page_json_apis(html: str, page_url: str,
                                 scope: str | None = None,
                                 max_apis: int = 4) -> list:
    """Extract JSON POST endpoints from inline scripts / visible text.

    Pure parity core shared by sync and async scanners (Phase 274).  The
    caller owns fetching ``html`` and reporting coverage; this function
    only parses and applies the safety / same-origin / scope rules.
    """
    from urllib.parse import urljoin, urlparse, urlunparse

    if not html:
        return []
    fallback_keys: list[str] = []
    try:
        for form in form_miner.extract_forms(html, page_url):
            for field in (form.get("fields") or []):
                name = str(field.get("name") or "")
                ftype = (field.get("type") or "text").lower()
                if (not name or name in fallback_keys
                        or ftype in ("hidden", "submit", "image", "button")):
                    continue
                fallback_keys.append(name)
    except Exception:
        fallback_keys = []
    base = urlparse(page_url)
    found: dict[str, list[str]] = {}
    order: list[str] = []
    for block in js_miner.extract_inline_scripts(html):
        for raw_url, keys in js_miner.extract_json_post_endpoints(
                block, fallback_keys=fallback_keys[:4]):
            try:
                full = urljoin(page_url, raw_url)
                fu = urlparse(full)
            except Exception:
                continue
            if fu.scheme not in ("http", "https") or fu.netloc != base.netloc:
                continue
            if scope and not full.startswith(scope):
                continue
            if UNSAFE_FORM_ACTION_RE.search(fu.path or "/"):
                continue
            low_keys = {str(k).lower() for k in keys}
            if low_keys & {"password", "passwd", "pass", "pwd",
                           "file", "upload"}:
                continue
            cleaned = urlunparse((fu.scheme, fu.netloc, fu.path or "/",
                                  fu.params, fu.query, ""))
            if cleaned not in found:
                found[cleaned] = []
                order.append(cleaned)
            for key in keys:
                if key not in found[cleaned] and len(found[cleaned]) < 3:
                    found[cleaned].append(key)
    out = []
    for clean in order[:max_apis]:
        keys = found.get(clean) or []
        if keys:
            out.append((clean, "POST", {}, {key: "a" for key in keys}))
    # Some JSON APIs are documented in visible page text rather than
    # submitted by inline JS (realworld_input-level2 shows
    # `POST JSON with {"name": "value"}`).  When no script-discovered
    # API was found, read a JSON object example from the visible text
    # when the page mentions POST + JSON, and probe that same-URL JSON
    # endpoint.  Bounded to one endpoint x three safe keys.
    if not out:
        import html as _html_mod
        try:
            visible = _html_mod.unescape(re.sub(
                r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", html))
            visible = re.sub(r"<[^>]+>", " ", visible)
        except Exception:
            visible = ""
        if (visible and re.search(r"\bPOST\b", visible)
                and re.search(r"\bJSON\b", visible, re.I)):
            for m in re.finditer(r"\{[^{}]{0,400}\}", visible):
                keys = []
                for km in re.finditer(
                        r'"([A-Za-z_][\w-]{0,40})"\s*:', m.group(0)):
                    key = km.group(1)
                    if key not in keys:
                        keys.append(key)
                low_keys = {k.lower() for k in keys}
                if not keys or (low_keys & {
                        "password", "passwd", "pass", "pwd",
                        "file", "upload"}):
                    continue
                try:
                    fu = urlparse(page_url)
                    clean = urlunparse((fu.scheme, fu.netloc,
                                        fu.path or "/", "", "", ""))
                except Exception:
                    continue
                if (fu.scheme not in ("http", "https")
                        or (scope and not clean.startswith(scope))
                        or UNSAFE_FORM_ACTION_RE.search(fu.path or "/")):
                    continue
                out.append((clean, "POST", {},
                            {key: "a" for key in keys[:3]}))
                break
    return out


class CrawlMixin:
    """Crawler / attack-surface discovery methods."""

    _UNSAFE_FORM_ACTION_RE = UNSAFE_FORM_ACTION_RE

    def _discover_same_page_forms(self, url: str, params: dict | None = None,
                                  max_forms: int = 4) -> list:
        """Discover and fill forms on the entry page itself -- no link crawl.

        ``--crawl`` walks the whole site, which is far too broad (and can
        leave the intended scope) when the operator only asked to scan one
        URL.  But a single URL often *is* a form page: a POST endpoint whose
        GET renders the input, a comment form, a PDF-generator form.  Without
        this bounded pass, scanning that URL with its query string only ever
        tests the GET side and misses the write endpoint completely.

        Returns ``(url, method, params, data)`` tuples safe to append to the
        endpoint list.  Bounded to ``max_forms`` per page and skips
        destructive/logout/password/file forms on purpose.
        """
        self._same_page_html = ""
        self._same_page_final_url = ""
        if not url:
            return []
        try:
            resp = self.req.get(url, params=params or None)
            self._bump()
        except Exception:
            return []
        html = getattr(resp, "text", "") or ""
        self._same_page_html = html
        self._same_page_final_url = getattr(resp, "url", "") or url
        # Phase 267 follow-up: a redirect landing on another document (e.g.
        # open-redirect controls 302 -> "/") is not this endpoint's own page.
        # Discovering the destination's forms/JSON APIs scanned "/" and
        # produced the lone unmatched "/" finding in the 2026-12-25 run.
        # Compare against the FULL requested URL (including params); passing
        # the bare base URL makes a normal ?query=a response look like a
        # cross-document redirect and silently drops same-page forms
        # (multipart-level1 regression caught before commit).
        _requested = url
        if params:
            from urllib.parse import urlencode
            _qs = urlencode(params, doseq=True)
            if _qs:
                _requested = (url + ("&" if "?" in url else "?") + _qs)
        if doc_kind_mod.is_cross_document_redirect(
                _requested, self._same_page_final_url):
            self._same_page_html = ""
            self._same_page_final_url = ""
            return []
        if not html or "<form" not in html.lower():
            return []
        try:
            final_url = getattr(resp, "url", "") or url
            forms = form_miner.forms_to_endpoints(html, final_url)
            raw_forms = form_miner.extract_forms(html, final_url)
        except Exception:
            return []

        def _is_404(f_url):
            try:
                probe = self.req.get(f_url)
                self._bump()
                return getattr(probe, "status_code", 0) == 404
            except Exception:
                return True

        out = same_page_form_candidates(
            forms, raw_forms, url, final_url,
            scope=getattr(self, "scope", None),
            is_404=_is_404, max_forms=max_forms)
        if out:
            self.coverage.touch_layer(
                url, "L9_same_page_forms", "GET",
                detail=f"discovered {len(out)} form(s) without crawl")
        return out

    def _try_same_page_form_stored(self, page_url: str,
                                   params: dict | None,
                                   forms: list) -> bool:
        """Phase 268: bounded form-submit -> revisit stored check.

        A same-page form POST may create server-side/session state that the
        entry page renders on the next GET (XSSMaze modern-bypass-level1:
        POST /save stores a draft, Set-Cookie session_id, then preview
        renders it).  The normal endpoint scan only sees the POST JSON ack,
        so it cannot confirm the stored reflection.  Use a private clone per
        attempt (so the session cookie set by the POST survives only into
        the paired GET), submit a small fixed set of html_element payloads
        into up to two visible fields of up to two POST forms, then re-fetch
        the original page and verify the token structurally.  The finding is
        reported on ``page_url`` (the viewer) with proof.inject_url pointing
        at the form action -- never on the write endpoint, which is not a
        catalogued XSS page.
        """
        if not forms:
            return False
        post_forms = [f for f in forms
                      if (f[1] or "").upper() == "POST" and (f[3] or {})]
        if not post_forms:
            return False
        self.coverage.touch_layer(
            page_url, "L4_stored_form", "GET",
            detail="same-page form submit -> revisit stored check")
        for f_url, f_method, f_params, f_data in post_forms[:2]:
            fields = [str(k) for k in (f_data or {}) if k]
            for field in fields[:2]:
                token = "xsst_" + secrets.token_hex(4)
                stored_payloads = (
                    f"<svg/onload=alert('{token}')>",
                    f"<img src=x onerror=alert('{token}')>",
                    f"\"><svg/onload=alert('{token}')>",
                )
                for payload in stored_payloads:
                    try:
                        rel = self.req.clone()
                    except Exception:
                        rel = self.req
                    post_data = dict(f_data or {})
                    post_data[field] = payload
                    try:
                        rel.request("POST", f_url, params=f_params or None,
                                    data=post_data)
                        self._bump()
                        self.coverage.record_request(page_url, "POST")
                    except Exception:
                        continue
                    try:
                        vresp = rel.get(page_url, params=params or None,
                                        cache_get=False)
                        self._bump()
                        self.coverage.record_request(page_url, "GET")
                    except Exception:
                        continue
                    view_text = getattr(vresp, "text", "") or ""
                    if token not in view_text:
                        continue
                    v = verifier.verify_semantic(
                        view_text, token,
                        response_headers=dict(vresp.headers),
                        response_url=page_url)
                    if not v.get("confirmed"):
                        continue
                    _d0 = (
                        f"form {f_url} field '{field}' persisted and rendered "
                        f"on {page_url} ({v['detail']}; same-session "
                        f"submit+revisit roundtrip)")
                    _cls, _conf, _det = _grade_evidence(None, "high", _d0)
                    self._add(Finding(**{
                        "url": page_url, "method": "GET", "param": field,
                        "type": "stored", "context": "stored_view",
                        "payload": payload,
                        "transform": ["same_page_form_roundtrip"],
                        "severity": "high", "confidence": _conf,
                        "detail": _det, "evidence_class": _cls,
                        "proof": {
                            "inject_url": f_url,
                            "view_url": page_url,
                            "token": token,
                            "snippet": _safe_snippet(view_text, token),
                        },
                    }))
                    self.coverage.record_finding(page_url, "GET")
                    return True
        return False

    def _discover_same_page_json_apis(self, url: str,
                                      params: dict | None = None,
                                      max_apis: int = 4) -> list:
        """Discover JSON POST endpoints submitted by inline page scripts.

        Reuses the entry-page response cached by ``_discover_same_page_forms``
        when available (no second GET).  Bounded to inline scripts, same-origin
        URLs, safe action paths and at most three JSON keys per endpoint.
        Returns ``(url, "POST", {}, json_doc)`` tuples for ``scan_target`` to
        scan through the existing JSON-body carrier.
        """
        html = getattr(self, "_same_page_html", "") or ""
        page_url = getattr(self, "_same_page_final_url", "") or url
        if not html:
            if not url:
                return []
            try:
                resp = self.req.get(url, params=params or None)
                self._bump()
                html = getattr(resp, "text", "") or ""
                page_url = getattr(resp, "url", "") or url
                _req = url
                if params:
                    from urllib.parse import urlencode
                    _qs = urlencode(params, doseq=True)
                    if _qs:
                        _req = url + ("&" if "?" in url else "?") + _qs
                if doc_kind_mod.is_cross_document_redirect(_req, page_url):
                    return []
            except Exception:
                return []
        out = discover_same_page_json_apis(
            html, page_url, scope=getattr(self, "scope", None),
            max_apis=max_apis)
        if out:
            self.coverage.touch_layer(
                url, "L9_same_page_json", "GET",
                detail=f"discovered {len(out)} JSON POST API(s)")
        return out

    def _mine_source_maps(self, script_url: str, js_text: str) -> list:
        """Mine the original sources behind a bundle's source map.

        Returns extra endpoints and records the disclosure finding itself.
        Two limits on purpose: one map fetched per script, and never a map
        reference that points off-origin -- a page naming somebody else's URL
        is not an invitation to fetch it.
        """
        from urllib.parse import urlparse

        from . import sourcemap
        from .budget import BudgetExhausted, CircuitOpen

        origin = urlparse(script_url).netloc
        extra: list = []
        for map_url in sourcemap.map_urls(script_url, js_text)[:1]:
            if urlparse(map_url).netloc != origin:
                continue
            try:
                body = self.req.get(map_url).text or ""
                self._bump()
            except (BudgetExhausted, CircuitOpen):
                raise       # a deliberate stop is not a per-map failure
            except Exception as e:
                if layer_guard.is_wiring_error(e):
                    _log.warning("[layer:js_miner] %s: %s -- source-map "
                                 "ingestion OFF until the defect is fixed",
                                 type(e).__name__, e)
                continue
            result = sourcemap.analyze_map(body)
            if not result["ok"] or not result["js"]:
                continue
            extra.extend(js_miner.mine_js_file(result["js"]).get("endpoints", []))
            fields = sourcemap.disclosure(map_url, result, script_url)
            if fields:
                self._add(Finding(**fields))
                self.coverage.record_finding(script_url, "GET")
        return extra

    def _crawl_spa(self, start_url):
        """Phase 18: SPA headless crawler entry point.

        Constructs a SpaCrawler configured from the Scanner's options and
        the Requester's session cookies (P3-1: headless session sharing),
        then delegates to it.  SpaCrawler falls back to ``_crawl()``
        internally when Playwright is unavailable.
        """
        # P3-1: export the requester's session cookies so the SPA crawler
        # visits authenticated routes in the same session as the scanner.
        cookies: dict = {}
        try:
            jar = getattr(self.req, "session", None)
            if jar is not None and getattr(jar, "cookies", None) is not None:
                # RequestsCookieJar -> dict (drops domain/path metadata;
                # Playwright will re-scope them to the target origin).
                cookies = {c.name: c.value
                           for c in jar.cookies if c.name}
        except Exception:
            cookies = {}
        # Export extra headers (User-Agent etc.) so the SPA browser matches
        # the scanner's HTTP fingerprint.
        extra_headers: dict = {}
        try:
            hdrs = getattr(self.req.session, "headers", None)
            if hdrs is not None:
                # Skip auto-managed headers (Host, Cookie) that Playwright
                # sets itself; keep only the operator-supplied ones.
                skip = {"host", "cookie", "content-length", "accept-encoding"}
                extra_headers = {k: v for k, v in hdrs.items()
                                 if k.lower() not in skip}
        except Exception:
            extra_headers = {}

        crawler = spa_mod.SpaCrawler(
            max_depth=self.crawl_depth,
            scope=self.scope,
            timeout=20,
            headless=True,
            per_page_budget_s=8.0,
            max_total_pages=50,
            max_clicks_per_page=10,
            verbose=self.verbose,
            cookies=cookies,
            extra_headers=extra_headers,
        )
        # Wire the bump callback so SpaCrawler navigations increment the
        # parent scanner's requests_made counter (keeps reports accurate).
        crawler._bump = self._bump
        found = crawler.crawl(start_url, fallback_crawler=self._crawl)
        # Phase 209: the browser crawler renders and follows links -- it does
        # not read the bundle, so on a hash-routing SPA it registers no route
        # at all.  Measured on OWASP Juice Shop 20.2.0: 74 crawled endpoints,
        # zero of them carrying a fragment, while main.js declares 45 router
        # paths; the app's actual DOM XSS lives behind `#/search?q=`.  The
        # static `_crawl` path already mines those; do the same here, so the
        # operator gets the same target set whichever crawl engine ran.
        # `_merge_endpoints` keys on (url, method, param names), so the
        # Playwright-missing fallback (which returns _crawl's own list) is
        # unaffected.
        return spa_mod._merge_endpoints(
            found, self._js_hash_routes(start_url))

    def _js_hash_routes(self, url: str) -> list:
        """Fragment-routed pages reachable from one page's own scripts."""
        from urllib.parse import urlparse
        try:
            resp = self.req.get(url)
            self._bump()
        except Exception:
            return []
        text = getattr(resp, "text", "") or ""
        sources = [text]
        origin = urlparse(url).netloc
        for src in js_miner.resolve_urls(
                js_miner.extract_script_srcs(text), url)[:4]:
            sp = urlparse(src)
            if sp.netloc and sp.netloc != origin:
                continue  # never fetch a third-party bundle (授权纪律)
            try:
                sj = self.req.get(src)
                self._bump()
                sources.append(getattr(sj, "text", "") or "")
            except Exception:
                continue
        out, seen = [], set()
        for src_text in sources:
            for h_url in js_miner.hash_route_urls(src_text, url):
                if h_url in seen:
                    continue
                seen.add(h_url)
                out.append((h_url, "GET", {}, {}))
        if out:
            self.coverage.touch_layer(
                url, "L9_js_miner", "GET",
                detail=f"hash routes:{len(out)}")
        return out[:js_miner.MAX_HASH_ROUTES]

    def _mine_hidden_params(self, url: str, method: str,
                            existing_params: dict, existing_data: dict,
                            bav: bool = False) -> dict:
        """Phase 21-2: probe an endpoint for hidden parameters.

        Uses ``param_miner.mine_params`` to send candidate param names
        (debug, redirect, callback, ...) and detect which ones the server
        responds to differently.  Returns a dict of discovered params
        ready to merge into the endpoint's param dict.

        Bounded by ``max_payloads`` to avoid request explosion on large
        crawl sets.  Returns an empty dict if nothing interesting is found
        or if the request budget is exhausted.
        """
        if not url:
            return {}
        try:
            # Cap candidates to keep request volume bounded.  The miner
            # sends one request per candidate, so max_params=20 means at
            # most 20 extra requests per endpoint.
            budget = max(10, min(self.max_payloads, 20))
            # Phase 43: operator wordlist (--param-wordlist) prepended.
            extra = getattr(self, "param_wordlist", None) or None
            found = param_miner.mine_params(
                self.req, url, method=method,
                existing_params=existing_params or {},
                existing_data=existing_data or {},
                max_params=budget,
                verbose=self.verbose,
                mode="auto",
                extra_candidates=extra,
                bav=bav,
                # Phase 184: tracking-noise + operator --skip-param list.
                skip_params=getattr(self, "skip_params", None),
            )
        except Exception as e:
            if layer_guard.is_wiring_error(e):
                _log.warning("[layer:param_miner] %s: %s -- param mining is "
                             "OFF until the defect is fixed",
                             type(e).__name__, e)
            return {}
        out: dict = {}
        for p in found:
            name = p.get("name")
            if not name:
                continue
            # Phase 82: BAV confirmations become real findings (one per
            # kind) -- the adjacent-vulnerability classes DalFox reports
            # alongside XSS triage.
            for b in p.get("bav") or []:
                # Graded OUTSIDE the try below: that handler swallows every
                # exception, so a grading bug would silently delete findings
                # rather than surface as one.
                _cls, _conf, _det = _grade_evidence(
                    None, "medium",
                    f"BAV probe on param '{name}': {b['detail']}")
                try:
                    from .findings import Finding
                    self._add(Finding(
                        url=url, method=method, param=name,
                        type="bav", context=b["kind"],
                        payload="", transform=[],
                        severity="medium", confidence=_conf,
                        detail=_det, evidence_class=_cls,
                        headless=None, proof={"kind": b["kind"]},
                    ))
                except Exception:
                    pass
            # Only add params that either reflect or cause a notable
            # response change (length_delta > 50 or status delta).
            if p.get("reflected") or p.get("length_delta", 0) > 50 \
                    or p.get("status_delta", 0) != 0:
                out[name] = "xss"
        return out

    def _crawl(self, start_url):
        """Deep crawler: breadth-first discover of in-scope endpoints.

        Follows same-origin (and optional ``scope`` prefix) <a href> links up to
        ``crawl_depth`` levels, and extracts <form> endpoints (GET/POST).  Every
        in-scope page is returned as a scannable endpoint (with its query params
        if any) so DOM sinks are covered even on param-less pages.  Returns a
        flat, deduped list of ``(url, method, params, data)`` tuples.
        """
        from bs4 import BeautifulSoup
        from collections import deque
        from urllib.parse import urlparse, urljoin
        base = urlparse(start_url)
        same_origin = base.netloc
        start_nurl = _norm(start_url).split("?", 1)[0]
        queue: deque = deque([(start_url, 0)])
        visited: set = set()
        endpoints: list = []
        seen_ep: set = set()
        max_depth = self.crawl_depth
        while queue:
            url, depth = queue.popleft()
            nurl = _norm(url)
            if nurl in visited:
                continue
            visited.add(nurl)
            if depth > max_depth:
                continue
            try:
                resp = self.req.get(url)
                self._bump()
            except Exception:
                continue
            # Enqueue every in-scope link for further crawling.
            soup = BeautifulSoup(resp.text, _bs_parser())
            for a in soup.find_all("a", href=True):
                href = (a["href"] or "").strip()
                if not href or href.startswith(("#", "javascript:",
                                                "mailto:", "tel:", "data:")):
                    continue
                full = urljoin(url, href)
                fu = urlparse(full)
                if fu.netloc != same_origin:
                    continue
                if self.scope and not full.startswith(self.scope):
                    continue
                nf = _norm(full)
                if nf not in visited:
                    queue.append((full, depth + 1))
            # Register discovered endpoints.
            # IMPORTANT: keep the query string ONLY in the params dict, never
            # embedded in the URL.  scan_endpoint() also passes ``params`` to
            # the requester, so an embedded ?q=hi PLUS params={q:marker} would
            # produce a duplicate/merged ?q=hi&q=marker and the server would
            # read the first value (hi); the marker never reflects and the
            # reflected layer silently misses every crawled query-param endpoint.
            # 1) links carrying query params -> GET endpoint
            for a in soup.find_all("a", href=True):
                href = (a["href"] or "").strip()
                if not href or "?" not in href:
                    continue
                full = urljoin(url, href)
                fu = urlparse(full)
                if fu.netloc != same_origin:
                    continue
                if self.scope and not full.startswith(self.scope):
                    continue
                q = full.split("?", 1)[1]
                params = {k.split("=")[0]: "xss" for k in q.split("&") if k}
                ep_url = _norm(full).split("?", 1)[0]
                key = ("GET", ep_url, tuple(sorted(params)))
                if key not in seen_ep:
                    seen_ep.add(key)
                    endpoints.append((ep_url, "GET", params, {}))
            # 2) every in-scope page itself -> scan it (covers DOM on param-less
            #    pages like /dom). Use normalized URL with query stripped, no
            #    params.  Skip the start URL: scan_target() already scans it as
            #    endpoints[0], so registering it here would duplicate the DOM
            #    analysis pass.
            page_url = _norm(url).split("?", 1)[0]
            if page_url == start_nurl:
                pass  # already endpoints[0]
            else:
                page_key = ("PAGE", page_url, "")
                if page_key not in seen_ep:
                    seen_ep.add(page_key)
                    endpoints.append((page_url, "GET", {}, {}))
            # 3) forms -> GET/POST endpoint with discovered inputs.
            # Phase 21-2: use form_miner for complete field coverage
            # (textarea/select/checkbox/radio/hidden), replacing the
            # old input-only extraction that missed half the field types.
            try:
                forms_found = form_miner.forms_to_endpoints(resp.text, url)
                if forms_found:
                    self.coverage.touch_layer(
                        url, "L9_form_miner", "GET",
                        detail=f"discovered {len(forms_found)} form(s)")
                for ep in forms_found:
                    f_url, f_method, f_params, f_data = ep
                    fu = urlparse(f_url)
                    if fu.netloc != same_origin:
                        continue
                    if self.scope and not f_url.startswith(self.scope):
                        continue
                    act_url = _norm(f_url).split("?", 1)[0]
                    fields = f_params or f_data
                    key = (f_method, act_url, tuple(sorted(fields)))
                    if key not in seen_ep:
                        seen_ep.add(key)
                        endpoints.append((act_url, f_method, f_params, f_data))
            except Exception:
                # Fall back to the old BS4 form extraction if form_miner
                # blows up (keeps the scan resilient).
                for form in soup.find_all("form"):
                    action = urljoin(url, form.get("action") or url)
                    fu = urlparse(action)
                    if fu.netloc != same_origin:
                        continue
                    if self.scope and not action.startswith(self.scope):
                        continue
                    method = (form.get("method") or "GET").upper()
                    inputs = {i.get("name"): (i.get("value") or "xss")
                              for i in form.find_all("input")
                              if i.get("name")}
                    if inputs:
                        act_url = _norm(action).split("?", 1)[0]
                        key = (method, act_url, tuple(sorted(inputs)))
                        if key not in seen_ep:
                            seen_ep.add(key)
                            data = inputs if method == "POST" else {}
                            params = {} if method == "POST" else inputs
                            endpoints.append((act_url, method, params, data))
            # Phase 21-2: mine JS for hidden endpoints (fetch/axios/XHR/
            # route definitions).  These are endpoints referenced in JS
            # source but never linked via <a href> -- common in SPAs.
            # Only fetch external JS at depth 0 to avoid blowing up the
            # request count on deep crawls.
            try:
                js_result = js_miner.mine_html(resp.text, url)
                js_endpoints: list[tuple[str, str]] = list(
                    js_result.get("inline_endpoints", []))
                # Phase 209: routes the SPA reaches through the URL fragment.
                # Routes mined as `route` kind above resolve to SERVER paths
                # (`/search`), which a hash-routing app never routes at all --
                # the client reads its route from location.hash.  Inline
                # script text is part of resp.text, so one pass covers it.
                hash_urls: list[str] = list(
                    js_miner.hash_route_urls(resp.text, url))
                if js_endpoints or js_result.get("external_scripts"):
                    self.coverage.touch_layer(
                        url, "L9_js_miner", "GET",
                        detail=f"inline:{len(js_endpoints)} "
                               f"scripts:{len(js_result.get('external_scripts', []))}")
                # Fetch external scripts (only at shallow depth to limit
                # request volume; deep-crawl pages rarely define new routes).
                if depth == 0:
                    for script_url in js_result.get("external_scripts", [])[:8]:
                        try:
                            sj = self.req.get(script_url)
                            self._bump()
                            ext = js_miner.mine_js_file(sj.text or "")
                            js_endpoints.extend(ext.get("endpoints", []))
                            hash_urls.extend(
                                js_miner.hash_route_urls(sj.text or "", url))
                            # Phase 189: the bundle's source map, when the
                            # target ships one, is the un-minified source --
                            # mine THAT too, and say so as a disclosure.
                            js_endpoints.extend(
                                self._mine_source_maps(script_url, sj.text or ""))
                        except Exception as e:
                            if layer_guard.is_wiring_error(e):
                                _log.warning(
                                    "[layer:js_miner] %s: %s -- JS mining "
                                    "is OFF until the defect is fixed",
                                    type(e).__name__, e)
                            continue
                # Resolve + register discovered JS endpoints.
                for ep_url, kind in js_endpoints:
                    resolved = urljoin(url, ep_url)
                    ru = urlparse(resolved)
                    if ru.netloc != same_origin:
                        continue
                    if self.scope and not resolved.startswith(self.scope):
                        continue
                    # If the JS endpoint has a query string, treat it as a
                    # GET endpoint with those params.
                    if "?" in resolved:
                        q = resolved.split("?", 1)[1]
                        params = {k.split("=")[0]: "xss"
                                  for k in q.split("&") if k}
                        ep_u = _norm(resolved).split("?", 1)[0]
                        key = ("GET", ep_u, tuple(sorted(params)))
                        if key not in seen_ep:
                            seen_ep.add(key)
                            endpoints.append((ep_u, "GET", params, {}))
                    else:
                        ep_u = _norm(resolved).split("?", 1)[0]
                        page_key = ("PAGE", ep_u, "")
                        if page_key not in seen_ep:
                            seen_ep.add(page_key)
                            endpoints.append((ep_u, "GET", {}, {}))
                # Register the fragment-routed pages.  The URL is kept
                # verbatim (fragment and all): the point of these endpoints is
                # the part of the URL the server never sees.  Capped on the
                # UNION, not per source: `hash_urls` accumulates the inline
                # block and up to 8 external scripts, so without this a page
                # whose bundles each declare routes would register ~100
                # endpoints and pay a browser probe pass for every one.
                for h_url in list(dict.fromkeys(hash_urls))[:js_miner.MAX_HASH_ROUTES]:
                    page_key = ("PAGE", h_url, "")
                    if page_key not in seen_ep:
                        seen_ep.add(page_key)
                        endpoints.append((h_url, "GET", {}, {}))
            except Exception as e:
                # JS mining is best-effort; never break the crawl.  Wiring
                # defects still escalate -- silent layer loss is worse than
                # a noisy crawl.
                if layer_guard.is_wiring_error(e):
                    _log.warning("[layer:js_endpoints] %s: %s",
                                 type(e).__name__, e)
        return endpoints


def _abs(base, link):
    from urllib.parse import urljoin
    return urljoin(base, link)

