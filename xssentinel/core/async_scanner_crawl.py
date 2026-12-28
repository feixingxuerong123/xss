# -*- coding: utf-8 -*-
"""Hidden-parameter mining, endpoint/source-map mining, BFS crawl.

Phase 191: pure movement out of ``async_scanner.py``.  No method body
was edited here -- ``dev/_p191_baseline.py after`` hashes every method's
source and compares it against the pre-split snapshot.
"""
from __future__ import annotations
import asyncio
import secrets
from typing import AsyncIterator
from urllib.parse import urlparse, urljoin
from .scanner import Finding
from .requester import CountingRequester, JsonBody
from . import layer_guard
from . import verifier
from .budget import BudgetExhausted, CircuitOpen
from .findings import _grade_evidence, _safe_snippet
from .scanner_crawl import (
    discover_same_page_json_apis,
    same_page_form_candidates,
)
from .async_scanner_common import (
    _AsyncScannerShim, _extract_links, _log, _body_kwargs,
)


class _OfflineSession:
    """Refuses every request (Phase 200 hermeticity guard).

    Stands in for ``Requester.session`` while no real aiohttp transport
    is active: the sync layers' probes must not leak to the real network
    from a stubbed session.  Implements the small surface the layers and
    the Requester touch -- everything raises, the attributes exist so
    unrelated attribute reads do not explode.
    """

    headers: dict = {}
    proxies: dict = {}
    cookies: dict = {}
    verify = True

    def request(self, method, url, **kw):
        raise RuntimeError(
            "sync-layer transport is offline: no aiohttp-backed session "
            "is active, so this probe would leak to the real network")

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def send(self, request, **kw):
        return self.request(request.method, request.url)

    def close(self):
        pass


class AsyncCrawlMixin:
    """Hidden-parameter mining, endpoint/source-map mining, BFS crawl.

    Mixed into ``AsyncScanner``; every method below is verbatim from the
    pre-split file.
    """
    async def _mine_hidden_params_async(self, url: str, method: str,
                                        params: dict, data: dict) -> dict:
        """Phase 133: hidden-parameter mining (sync parity).

        Sync merges ``param_miner``'s discoveries into the endpoint's
        params *before* probing it (scanner.py:302-324).  Async never had
        an equivalent, so an endpoint whose interesting parameter has no
        UI hint was only ever probed with the parameters already in the
        URL -- benchmark case pos-pmmine-01 was a clean sync TP / async FN
        (sync 46 requests, async 10).

        ``param_miner`` issues blocking requests, so this runs the sync
        miner in a worker thread against the shared sync Requester.

        BAV is deliberately NOT enabled here: the CLI documents ``--bav`` as
        sync-only, and half-implementing it would be worse than not
        claiming it.
        """
        shim = _AsyncScannerShim(self)
        try:
            # Counting proxy: the miner never bumps a counter itself, so
            # without this its ~N probe requests would not show up at all.
            shim.req = CountingRequester(self._get_sync_requester(),
                                     shim._bump)
            found = await asyncio.to_thread(
                shim._mine_hidden_params, url, method, params, data, False)
            self.requests_made += shim.requests_made
            return dict(found or {})
        except (BudgetExhausted, CircuitOpen) as e:
            # Phase 142: a budget stop while mining must NOT abort the scan.
            # The page tasks created afterwards include layers that cost no
            # requests at all (L6 CSP header analysis, L3 DOM static), and
            # re-raising here meant they never ran -- a bypassable CSP went
            # unreported purely because the miner had spent the cap first.
            # Record the reason and fall through; the request-driven layers
            # still raise on their own through _throttle, which propagates
            # out of _drain_agen exactly as before.
            _log.debug("async hidden-param mining stopped early: %s", e)
            return {}
        except Exception as e:
            _log.warning("async hidden-param mining error: %s", e,
                         exc_info=self.verbose)
            return {}

    def _get_sync_requester(self):
        """Lazily-built sync Requester for thread-offloaded sync layers.

        The transport layers (header/path/cookie/error XSS) need a
        blocking ``requests`` client.  The async scanner has none -- the
        shim's ``req`` is None and those layers' own try/except used to
        degrade to no-ops.  Build one sharing the scan's timeout / headers
        / cookies / proxy / TLS / rate-limit settings, once per scan.

        Phase 200 hermeticity guard: this requester hits the REAL network,
        which is only legitimate while a real aiohttp transport is active
        (``scan()`` sets ``_sync_layers_online``).  CONSTRUCTION stays
        legal -- wiring tests capture the requester and assert it is
        passed through -- but while no live transport exists its session
        is replaced with one that REFUSES every request, so the layers
        degrade to "unavailable" (their own try/except) instead of
        leaking probes to the real network from a stubbed session:
        measured, 6 leaked L7 probes x 7-11s of DNS timeout each was the
        "55s per _probe_param" recorded in OPTIMIZATION 3.8.
        """
        req = getattr(self, "_sync_requester", None)
        if req is None:
            from .requester import Requester
            req = Requester(
                timeout=self.timeout,
                proxy=self._next_proxy(),
                headers=dict(self.headers),
                cookies=dict(self.cookies),
                verify_ssl=self.verify_ssl,
                rate_limit=self.rate_limit,
                jitter=self.jitter_ratio,
            )
            if not getattr(self, "_sync_layers_online", False):
                req.session = _OfflineSession()
            self._sync_requester = req
        return req

    async def _crawl_mine_endpoints(self, text: str, url: str, depth: int,
                                    findings: list | None = None
                                    ) -> list[tuple[str, str, dict, dict]]:
        """Phase 176s: form + JS endpoint mining (sync parity).

        ``_extract_links`` collects ``<a href>`` and bare form *actions* --
        with no fields attached.  Two whole discovery classes were therefore
        missing from ``--async`` crawls:

          * forms: ``form_miner`` also recovers textarea / select /
            checkbox / radio / hidden inputs, so the endpoint gets probed
            with the fields the server actually reads
            (scanner_crawl.py:250).
          * JS routes: endpoints referenced in inline or external script but
            never linked via ``<a href>`` -- the common SPA case
            (scanner_crawl.py:300).

        Either way an endpoint discovered without its parameters cannot
        reflect anything, so these were silent false negatives rather than
        merely thinner coverage (pos-formmine-01 / pos-jsmine-01).

        External scripts are fetched at depth 0 only, mirroring sync's
        request-volume guard.

        ``findings`` is an optional out-list: a source-map disclosure is not
        an endpoint, and this function's contract (and its two wiring tests)
        is a list of endpoints, so observations go there for the caller to
        yield.
        """
        found: list[tuple[str, str, dict, dict]] = []
        sink_findings = findings if findings is not None else []
        origin = urlparse(url).netloc
        # 1) forms -> endpoint with the fields the markup declares.
        try:
            from . import form_miner
            for f_url, f_method, f_params, f_data in (
                    form_miner.forms_to_endpoints(text, url) or []):
                if urlparse(f_url).netloc != origin:
                    continue
                found.append((f_url, f_method or "GET", dict(f_params or {}),
                              dict(f_data or {})))
        except Exception as e:
            # Wiring defects escalate before the swallow.  Sync does the
            # same at scanner_crawl.py:349-352 ("silent layer loss is worse
            # than a noisy crawl") -- a debug-level catch here would hide a
            # renamed layer function as "this page had no forms", which is
            # the exact shape that cost the async engine its ctx.classify
            # outage (see tests/test_async_wiring.py).
            if layer_guard.is_wiring_error(e):
                _log.warning("[layer:async_form_miner] %s: %s",
                             type(e).__name__, e)
            _log.debug("async form mining failed on %s: %s", url, e)
        # 2) routes defined in JS rather than in markup.
        try:
            from . import js_miner
            res = js_miner.mine_html(text, url) or {}
            eps = list(res.get("inline_endpoints") or [])
            # Phase 209 (sync parity, scanner_crawl.py): routes a hash-routing
            # SPA reaches only through location.hash.  Inline script text is
            # part of `text`, so one pass covers it.  Resolved as server paths
            # they are probed against a route the client never reads.
            hash_urls: list[str] = list(js_miner.hash_route_urls(text, url))
            if depth == 0:
                for s_url in (res.get("external_scripts") or [])[:8]:
                    try:
                        # _throttle FIRST, then send, then count -- the
                        # ordering every other async send uses.  Without it
                        # this mining traffic sailed past --max-requests and
                        # inflated the total, which is Phase 142's bug in a
                        # new place.
                        await self._throttle(s_url)
                        req = self._get_sync_requester()
                        sj = await asyncio.to_thread(req.get, s_url)
                        self.requests_made += 1
                        eps.extend(
                            (js_miner.mine_js_file(sj.text or "") or {})
                            .get("endpoints", []))
                        hash_urls.extend(
                            js_miner.hash_route_urls(sj.text or "", url))
                        # Phase 189: mine the bundle's source map too -- the
                        # un-minified original carries routes the minifier
                        # renamed away (sync: CrawlMixin._mine_source_maps).
                        await self._mine_source_maps(
                            s_url, sj.text or "", sink_findings)
                    except (BudgetExhausted, CircuitOpen):
                        raise    # a budget stop is not a mining bug
                    except Exception:
                        continue
            for ep_url, _kind in eps:
                resolved = urljoin(url, ep_url)
                if urlparse(resolved).netloc != origin:
                    continue
                params: dict = {}
                if "?" in resolved:
                    q = resolved.split("?", 1)[1]
                    params = {k.split("=")[0]: "xss"
                              for k in q.split("&") if k}
                    resolved = urljoin(
                        resolved, urlparse(resolved).path or "/")
                found.append((resolved, "GET", params, {}))
            # Register the fragment-routed pages verbatim: the part of the
            # URL that matters here is the part the server never sees.
            # Capped on the union (sync parity, scanner_crawl.py) -- this list
            # accumulates the inline block and up to 8 fetched bundles.
            _have = {f[0] for f in found}
            for h_url in list(dict.fromkeys(hash_urls))[
                    :js_miner.MAX_HASH_ROUTES]:
                if h_url not in _have:
                    _have.add(h_url)
                    found.append((h_url, "GET", {}, {}))
        except Exception as e:
            if layer_guard.is_wiring_error(e):
                _log.warning("[layer:async_js_miner] %s: %s",
                             type(e).__name__, e)
            _log.debug("async JS mining failed on %s: %s", url, e)
        return found

    async def _mine_source_maps(self, script_url: str, js_text: str,
                                findings: list) -> list:
        """Async twin of ``CrawlMixin._mine_source_maps`` (Phase 189).

        Same two limits: one map fetched per script, never off-origin.  The
        disclosure goes into the caller's ``findings`` out-list because this
        is not an endpoint; see ``_crawl_mine_endpoints``.
        """
        from . import js_miner
        from . import sourcemap

        origin = urlparse(script_url).netloc
        extra: list = []
        for map_url in sourcemap.map_urls(script_url, js_text)[:1]:
            if urlparse(map_url).netloc != origin:
                continue
            try:
                await self._throttle(map_url)
                req = self._get_sync_requester()
                resp = await asyncio.to_thread(req.get, map_url)
                self.requests_made += 1
            except (BudgetExhausted, CircuitOpen):
                raise        # a budget stop is not a mining bug
            except Exception as e:
                if layer_guard.is_wiring_error(e):
                    _log.warning("[layer:async_js_miner] %s: %s -- source-map "
                                 "ingestion OFF until the defect is fixed",
                                 type(e).__name__, e)
                continue
            result = sourcemap.analyze_map(resp.text or "")
            if not result["ok"] or not result["js"]:
                continue
            extra.extend(js_miner.mine_js_file(result["js"]).get("endpoints", []))
            fields = sourcemap.disclosure(map_url, result, script_url)
            if fields:
                findings.append(Finding(**fields))
        return extra

    async def _crawl_page_layers(self, url: str, text: str,
                                 resp_headers: dict, params: dict,
                                 method: str = "GET",
                                 data: dict | None = None):
        """Phase 214/215/216: the page-level layers a CRAWLED endpoint gets.

        The parity target is ``scan_endpoint``'s stack.  CSP rides the
        endpoint's OWN response headers (Phase 215 plumbing) -- the seed
        gets the same layer from the main loop with the seed's headers.
        Phase 216 adds the L8 request-injection carriers and the JSONP
        audit: sync runs both on every crawled endpoint, and neither needs
        anything but the endpoint itself (JSONP opens its own short-lived
        session; L8's probes are a handful of requests).

        CORS and the XS-Leaks audit stay OUT deliberately: both dedupe per
        ORIGIN inside the layer (``_cors_checked`` / ``_xsleak_audited``),
        so a per-endpoint call is structurally unreachable after the seed's
        run -- wiring it would be a decorative call that can never fire.
        """
        async for finding in self._scan_dom_async(url, text, method, params):
            yield finding
        async for finding in self._scan_advanced_page(url, text, params):
            yield finding
        async for finding in self._scan_csp_async(url, resp_headers, text):
            yield finding
        async for finding in self._scan_request_layers(
                url, method, params, data or {}):
            yield finding
        async for finding in self._scan_jsonp_async(
                url, method, params, data or {}):
            yield finding

    # ------------------------------------------------------------------
    # Phase 274: same-page discovery parity with sync (Phase 259 / 265 /
    # 268).  Default single-URL async scans used to test only the GET
    # surface; a form page's POST handler, inline XHR JSON endpoint and
    # submit->revisit stored reflection were reachable only through
    # --crawl or a hand-written endpoint.  These helpers reuse the pure
    # filter/parse cores in scanner_crawl so safety rules cannot drift.
    # ------------------------------------------------------------------

    async def _same_page_action_is_404(self, session, f_url: str) -> bool:
        """Probe an off-path form action; True means discard it."""
        try:
            async with self._semaphore:
                await self._throttle(f_url)
                async with session.get(
                        f_url, headers=self._req_headers(self.headers),
                        proxy=self._next_proxy()) as probe:
                    status = getattr(probe, "status", 0)
                    await probe.read()
                    self.requests_made += 1
                    self._record_status(status)
            return status == 404
        except (BudgetExhausted, CircuitOpen):
            raise
        except Exception:
            return True

    async def _discover_same_page_forms_async(self, session, url: str,
                                              html: str, final_url: str,
                                              max_forms: int = 4) -> list:
        """Async parity for CrawlMixin._discover_same_page_forms."""
        if not url or not html or "<form" not in html.lower():
            return []
        final_url = final_url or url
        try:
            from . import form_miner
            forms = form_miner.forms_to_endpoints(html, final_url)
            raw_forms = form_miner.extract_forms(html, final_url)
        except Exception:
            return []
        scope = getattr(self, "scope", None)
        pending: list[str] = []

        def _collect(f_url):
            if f_url not in pending:
                pending.append(f_url)
            return False

        # First pass: apply every static filter and collect the off-path
        # actions that need a 404 probe (pure core stays sync).
        same_page_form_candidates(
            forms, raw_forms, url, final_url, scope=scope,
            is_404=_collect, max_forms=max(len(forms), 1))
        missing = set()
        for f_url in pending:
            if await self._same_page_action_is_404(session, f_url):
                missing.add(f_url)
        return same_page_form_candidates(
            forms, raw_forms, url, final_url, scope=scope,
            is_404=lambda u: u in missing, max_forms=max_forms)

    async def _fetch_discovered_baseline(self, session, url: str,
                                         method: str, params: dict | None,
                                         data: dict | None,
                                         json_doc: dict | None = None):
        """One budgeted request used before scanning a discovered endpoint."""
        if json_doc is not None:
            _dkw = _body_kwargs(JsonBody(dict(json_doc)))
        elif (self.json_body is not None
              and method.upper() != "GET"):
            _dkw = _body_kwargs(JsonBody(dict(self.json_body)))
        else:
            _dkw = _body_kwargs(data)
        async with self._semaphore:
            await self._throttle(url)
            async with session.request(
                    method, url, params=params or None,
                    headers=self._req_headers(self.headers),
                    proxy=self._next_proxy(), **_dkw) as resp:
                text = await resp.text()
                status = getattr(resp, "status", 200)
                headers = dict(resp.headers)
                _final = getattr(resp, "url", None)
                final_url = str(_final) if _final else url
                self.requests_made += 1
                self._record_status(status)
                return text, headers, final_url, status

    @staticmethod
    def _requested_with_params(url: str, params: dict | None) -> str:
        if not params:
            return url
        from urllib.parse import urlencode
        qs = urlencode(params, doseq=True)
        return (url + ("&" if "?" in url else "?") + qs) if qs else url

    async def _scan_form_endpoint_async(self, session, url: str,
                                        method: str, params: dict,
                                        data: dict):
        """Reflected + page layers for a same-page form endpoint."""
        from . import document_kind as doc_kind_mod
        try:
            text, headers, final_url, _status = (
                await self._fetch_discovered_baseline(
                    session, url, method, params, data))
        except (BudgetExhausted, CircuitOpen):
            raise
        except Exception as e:
            _log.debug("async same-page form baseline failed for %s: %s",
                       url, e)
            return
        try:
            redirected = doc_kind_mod.is_cross_document_redirect(
                self._requested_with_params(url, params), final_url)
            baseline = "" if redirected else text
            async for finding in self._scan_reflected(
                    session, url, method, params, data, baseline):
                yield finding
            if self.advanced_layers and not redirected:
                async for finding in self._crawl_page_layers(
                        url, text, headers, params, method, data):
                    yield finding
        except (BudgetExhausted, CircuitOpen):
            raise
        except Exception as e:
            _log.debug("async same-page form layer error for %s: %s", url, e)

    async def _scan_json_endpoint_async(self, session, url: str,
                                        params: dict, json_doc: dict):
        """JSON-body carrier parity for a discovered same-page XHR API."""
        from . import document_kind as doc_kind_mod
        previous = self.json_body
        self.json_body = dict(json_doc)
        try:
            try:
                text, headers, final_url, _status = (
                    await self._fetch_discovered_baseline(
                        session, url, "POST", params, {}, json_doc=json_doc))
            except (BudgetExhausted, CircuitOpen):
                raise
            except Exception as e:
                _log.debug("async same-page json baseline failed for %s: %s",
                           url, e)
                return
            try:
                redirected = doc_kind_mod.is_cross_document_redirect(
                    self._requested_with_params(url, params), final_url)
                baseline = "" if redirected else text
                async for finding in self._scan_reflected(
                        session, url, "POST", params, {}, baseline):
                    yield finding
                if self.advanced_layers and not redirected:
                    async for finding in self._crawl_page_layers(
                            url, text, headers, params, "POST", {}):
                        yield finding
            except (BudgetExhausted, CircuitOpen):
                raise
            except Exception as e:
                _log.debug("async same-page json layer error for %s: %s",
                           url, e)
        finally:
            self.json_body = previous

    async def _try_same_page_form_stored_async(self, page_url: str,
                                               params: dict | None,
                                               forms: list):
        """Phase 268 parity: form POST -> same-session revisit stored check.

        Mirrors the sync driver's bounds exactly: up to 2 POST forms x 2
        fields x 3 html_element payloads, private session per attempt so
        the POST's Set-Cookie survives only into its paired GET, and a
        finding on the viewer page whose proof points at the write action.
        """
        import aiohttp
        post_forms = [f for f in forms
                      if (f[1] or "").upper() == "POST" and (f[3] or {})]
        if not post_forms:
            return
        for f_url, _f_method, f_params, f_data in post_forms[:2]:
            fields = [str(k) for k in (f_data or {}) if k]
            for field in fields[:2]:
                token = "xsst_" + secrets.token_hex(4)
                stored_payloads = (
                    f"<svg/onload=alert('{token}')>",
                    f"<img src=x onerror=alert('{token}')>",
                    f"\"><svg/onload=alert('{token}')>",
                )
                for payload in stored_payloads:
                    post_data = dict(f_data or {})
                    post_data[field] = payload
                    try:
                        timeout = aiohttp.ClientTimeout(total=self.timeout)
                        connector = aiohttp.TCPConnector(
                            ssl=self.verify_ssl, limit=10)
                        _skw = self._session_kwargs(page_url)
                        # Manage the paired session cookie explicitly instead
                        # of relying on aiohttp's jar: its stdlib CookieJar
                        # refuses domain-less Set-Cookie on IP-literal hosts
                        # (127.0.0.1 -- exactly how local/maze targets look),
                        # while sync's requests jar accepts it.  DummyCookieJar
                        # disables the jar so an explicit Cookie header is the
                        # single source of truth for this private roundtrip.
                        _skw["cookie_jar"] = aiohttp.DummyCookieJar()
                        async with aiohttp.ClientSession(
                                timeout=timeout, connector=connector,
                                **_skw) as rel:
                            base_cookies = {}
                            _oc = getattr(self, "cookies", None) or {}
                            if isinstance(_oc, dict):
                                base_cookies = {str(k): str(v)
                                                for k, v in _oc.items()}

                            def _cookie_headers(extra):
                                hdrs = self._req_headers(self.headers)
                                merged = dict(base_cookies)
                                merged.update(extra or {})
                                if merged:
                                    existing = hdrs.get("Cookie") or hdrs.get(
                                        "cookie") or ""
                                    val = "; ".join(
                                        f"{k}={v}" for k, v in merged.items())
                                    hdrs["Cookie"] = (
                                        val + ("; " + existing
                                               if existing else ""))
                                return hdrs

                            async with self._semaphore:
                                await self._throttle(f_url)
                                async with rel.request(
                                        "POST", f_url,
                                        params=f_params or None,
                                        headers=_cookie_headers({}),
                                        proxy=self._next_proxy(),
                                        **_body_kwargs(post_data)) as post_resp:
                                    await post_resp.read()
                                    self.requests_made += 1
                                    self._record_status(getattr(
                                        post_resp, "status", 200))
                                    session_cookies = {}
                                    chain = list(getattr(
                                        post_resp, "history", ()) or ())
                                    chain.append(post_resp)
                                    for _r in chain:
                                        _hh = getattr(_r, "headers", {})
                                        _getall = getattr(_hh, "getall", None)
                                        _vals = (_getall("Set-Cookie", [])
                                                 if callable(_getall) else
                                                 [_hh.get("Set-Cookie")]
                                                 if _hh.get("Set-Cookie")
                                                 else [])
                                        from http.cookies import SimpleCookie
                                        for _raw in _vals:
                                            _sc = SimpleCookie()
                                            try:
                                                _sc.load(_raw)
                                            except Exception:
                                                continue
                                            for _n, _m in _sc.items():
                                                session_cookies[_n] = _m.value
                            async with self._semaphore:
                                await self._throttle(page_url)
                                async with rel.request(
                                        "GET", page_url,
                                        params=params or None,
                                        headers=_cookie_headers(session_cookies),
                                        proxy=self._next_proxy()) as vresp:
                                    view_text = await vresp.text()
                                    v_headers = dict(vresp.headers)
                                    self.requests_made += 1
                                    self._record_status(getattr(
                                        vresp, "status", 200))
                    except (BudgetExhausted, CircuitOpen):
                        raise
                    except Exception:
                        continue
                    if token not in view_text:
                        continue
                    v = await asyncio.to_thread(
                        verifier.verify_semantic, view_text, token,
                        response_headers=v_headers,
                        response_url=page_url)
                    if not v.get("confirmed"):
                        continue
                    _d0 = (
                        f"form {f_url} field '{field}' persisted and rendered "
                        f"on {page_url} ({v['detail']}; same-session "
                        f"submit+revisit roundtrip)")
                    _cls, _conf, _det = _grade_evidence(None, "high", _d0)
                    yield Finding(**{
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
                    })
                    return

    async def _scan_same_page_async(self, session, url: str, method: str,
                                    scan_params: dict | None,
                                    entry_params: dict | None,
                                    entry_data: dict | None,
                                    html: str, final_url: str):
        """Phase 259/265/268 combined async entry point for one GET page."""
        if not url or not html or method.upper() != "GET":
            return
        from . import document_kind as doc_kind_mod
        _requested = self._requested_with_params(url, entry_params)
        if final_url and doc_kind_mod.is_cross_document_redirect(
                _requested, final_url):
            return
        same_page_forms = []
        try:
            forms = await self._discover_same_page_forms_async(
                session, url, html, final_url)
            existing = {(
                method.upper(), url.rstrip("/"),
                tuple(sorted((scan_params or {}).keys())),
                tuple(sorted((entry_data or {}).keys())),
            )}
            for form_ep in forms:
                f_url, f_method, f_params, f_data = form_ep
                key = (
                    str(f_method).upper(), f_url.rstrip("/"),
                    tuple(sorted((f_params or {}).keys())),
                    tuple(sorted((f_data or {}).keys())),
                )
                if key in existing:
                    continue
                existing.add(key)
                same_page_forms.append(form_ep)
        except (BudgetExhausted, CircuitOpen):
            raise
        except Exception as e:
            _log.warning("async same-page form discovery error: %s", e,
                         exc_info=self.verbose)
        for f_url, f_method, f_params, f_data in same_page_forms:
            try:
                async for finding in self._scan_form_endpoint_async(
                        session, f_url, f_method, f_params, f_data):
                    yield finding
            except (BudgetExhausted, CircuitOpen):
                raise
            except Exception as e:
                _log.debug("async same-page form scan error for %s: %s",
                           f_url, e)
        if getattr(self, "json_body", None) is None:
            try:
                json_endpoints = discover_same_page_json_apis(
                    html, final_url or url,
                    scope=getattr(self, "scope", None))
            except Exception as e:
                _log.warning("async same-page json discovery error: %s", e,
                             exc_info=self.verbose)
                json_endpoints = []
            for j_url, _j_method, j_params, j_data in json_endpoints:
                try:
                    async for finding in self._scan_json_endpoint_async(
                            session, j_url, j_params, j_data):
                        yield finding
                except (BudgetExhausted, CircuitOpen):
                    raise
                except Exception as e:
                    _log.debug("async same-page json scan error for %s: %s",
                               j_url, e)
        if same_page_forms:
            try:
                async for finding in self._try_same_page_form_stored_async(
                        url, entry_params, same_page_forms):
                    yield finding
            except (BudgetExhausted, CircuitOpen):
                raise
            except Exception as e:
                _log.warning("async same-page stored form check error: %s",
                             e, exc_info=self.verbose)

    async def _crawl_and_scan(self, session, start_url: str,
                              start_text: str) -> AsyncIterator[Finding]:
        """L7 crawl: discover linked endpoints and scan them.

        Uses BFS with the configured ``crawl_depth``.  Link extraction
        runs in a thread (BeautifulSoup parse).

        Phase 24-1: switched from ``list.pop(0)`` (O(n) per pop) to
        ``collections.deque.popleft()`` (O(1)) so large crawl frontiers
        don't suffer quadratic slowdown.
        """
        try:
            from bs4 import BeautifulSoup  # noqa: F401  (可选依赖可用性探测:导入即使用)
        except ImportError:
            return
        from collections import deque

        visited: set[str] = {start_url}
        # Phase 176s: mined endpoints are keyed by (method, url, fields)
        # because the same URL reached with different fields is a different
        # target -- and the bare form action is already in `visited`.
        mined_seen: set[tuple] = set()
        # Phase 214: queue entries carry the delivery params and WHERE the
        # entry came from.  The seed must not be page-layered again at pop
        # time (the main loop already ran the full pipeline on it -- sync
        # parity: scanner_crawl registers the start URL as endpoints[0]
        # precisely so it is not scanned twice).
        queue: deque[tuple[str, int, dict, str]] = deque(
            [(start_url, 0, {}, "seed")])
        # Phase 215: a page is page-layered ONCE, keyed on the
        # fragment-stripped URL (sync registers /x#a and /x#b as one
        # endpoint; see the pop-time block below).
        layered_seen: set[str] = set()
        while queue:
            current_url, depth, pop_params, origin = queue.popleft()
            # Phase 214: only the SEED keeps the old depth short-circuit (the
            # main loop already ran the full pipeline on it; with
            # crawl_depth=0 the crawl adds nothing).  LINK entries at max
            # depth are now fetched and page-layered -- before this phase
            # they were never fetched at all and only ever got the
            # discovery-time reflection probe.
            if origin == "seed" and depth >= self.crawl_depth:
                continue
            # Fetch the page (or reuse start_text for the seed).
            if current_url == start_url:
                text = start_text
                resp_headers: dict = {}
            else:
                try:
                    async with self._semaphore:
                        await self._throttle(current_url)
                        async with session.get(
                            current_url, headers=self._req_headers(self.headers),
                            proxy=self._next_proxy(),
                        ) as resp:
                            text = await resp.text()
                            resp_headers = dict(resp.headers)
                            self.requests_made += 1
                            self._record_status(getattr(resp, "status", 200))
                except (BudgetExhausted, CircuitOpen):
                    raise        # Phase 86: stop crawling instead of skipping
                except Exception as e:
                    _log.debug("crawl fetch failed for %s: %s", current_url, e)
                    continue
            # Phase 214/215: page-level layers for LINK-discovered endpoints,
            # at the point where the page's OWN text is in hand.  At discovery
            # time only the parent's text exists -- analyzing that would be
            # static analysis of the wrong page -- but at pop time the
            # endpoint has just been fetched for link extraction anyway, so
            # the layers cost zero extra fetches (sync parity: every
            # registered endpoint gets the full scan_endpoint stack,
            # including the browser DOM layer).  The 2.1.1 record: before
            # this, a linked page with a DOM sink was invisible to --async,
            # whatever the marker reached through.  Phase 215: fragment-
            # bearing anchors layer too (the fragment is a taint source only
            # the browser reads), deduped on the fragment-stripped URL --
            # findings._norm drops fragments, so sync registers /x#a and
            # /x#b as ONE endpoint; two browser passes would be cost without
            # information.
            if origin == "link" and self.advanced_layers:
                layer_key = current_url.split("#", 1)[0]
                if layer_key not in layered_seen:
                    layered_seen.add(layer_key)
                    # De-parameterised URL + params dict, the shape
                    # scanner_crawl registers for sync.  This is a WIRE-SHAPE
                    # contract, not a delivery one (measured, mutation M2,
                    # 2026-10-11): handing the browser ``/sink?v=1`` plus
                    # ``params={"v": ...}`` does NOT lose the marker -- the
                    # engine's own named probes re-mark EVERY matching key
                    # (``_with_param_value`` assigns each ``k == name`` in
                    # the pair list), so even the merged ``?v=1&v=xss`` fires
                    # the sink.  What the bare URL buys is that the
                    # navigation carries one clean copy of the query instead
                    # of a doubled one.
                    bare_url = current_url.split("?", 1)[0]
                    async for finding in self._crawl_page_layers(
                            bare_url, text, resp_headers, pop_params):
                        yield finding            # Phase 214: extraction and mining stay depth-bounded exactly as
            # before -- a max-depth LINK entry was fetched for its OWN page
            # layers above, but contributes no child frontier.
            if depth >= self.crawl_depth:
                continue
            # Extract links (CPU-bound) -- run in thread.
            links = await asyncio.to_thread(_extract_links, text, current_url)
            for link in links:
                if link in visited:
                    continue
                visited.add(link)
                # Scan the discovered endpoint for reflected XSS.  Phase 46:
                # a link carrying query params (?q=hi&debug=1) is scanned as
                # a GET endpoint with those params in the params dict and the
                # URL de-parameterised -- the old call passed ({}, {}) so the
                # query never reached the reflection probe and every crawled
                # query-param endpoint was silently skipped (sync crawler
                # parity: scanner_crawl.py).  Phase 214: the same params ride
                # the queue so the pop-time page layers (below) see the
                # delivery shape too; the queue keeps the FULL link, exactly
                # as before.
                cparams: dict = {}
                scan_url = link
                if "?" in link:
                    fu = urlparse(link)
                    q = link.split("?", 1)[1]
                    cparams = {k.split("=")[0]: "xss"
                               for k in q.split("&") if k}
                    scan_url = urljoin(link, fu.path or "/")
                queue.append((link, depth + 1, cparams, "link"))
                async for finding in self._scan_reflected(
                        session, scan_url, "GET", cparams, {}, text):
                    yield finding

            # Phase 176s: form + JS mining, in addition to <a href> links.
            # These arrive WITH their parameters, so unlike the link loop
            # above they can actually carry a payload.
            mined_observations: list[Finding] = []
            for m_url, m_method, m_params, m_data in await (
                    self._crawl_mine_endpoints(text, current_url, depth,
                                               mined_observations)):
                # Phase 209: a fragment-bearing endpoint is a client-side
                # route.  The ``split("?")`` below would cut the route's own
                # query away (that "?" sits INSIDE the fragment, which the
                # server never sees), and reflection-only probing then walks
                # past a sink that can only be examined in a browser.  Sync
                # registers these URLs verbatim and runs its DOM layer on
                # crawled endpoints; measured on OWASP Juice Shop 20.2.0, the
                # same target gave sync 1 browser-executed high DOM finding
                # and async 0 findings over 374 requests.
                if urlparse(m_url).fragment:
                    frag_key = (m_method, m_url, ())
                    if frag_key in mined_seen:
                        continue
                    mined_seen.add(frag_key)
                    if self.advanced_layers:
                        async for finding in self._scan_dom_async(
                                m_url, text, m_method, m_params):
                            yield finding
                    continue
                m_base = m_url.split("?", 1)[0]
                key = (m_method, m_base,
                       tuple(sorted(set(m_params) | set(m_data))))
                if key in mined_seen:
                    continue
                mined_seen.add(key)
                async for finding in self._scan_reflected(
                        session, m_base, m_method, m_params, m_data, text):
                    yield finding
                if self.advanced_layers and not urlparse(m_url).fragment:
                    # Phase 215: mined NON-fragment endpoints get the page
                    # layers too.  Nothing else ever fetches them (they are
                    # not walked), so this GET is the page-text source --
                    # sync pays the same GET inside scan_endpoint.  The DOM
                    # layer's own static gates (page_has_client_js /
                    # page_can_run_sink) keep the browser off non-HTML
                    # endpoints, so an API form action costs a GET, not a
                    # browser pass.
                    try:
                        async with self._semaphore:
                            await self._throttle(m_base)
                            async with session.get(
                                    m_base,
                                    headers=self._req_headers(self.headers),
                                    proxy=self._next_proxy()) as m_resp:
                                m_text = await m_resp.text()
                                m_headers = dict(m_resp.headers)
                                self.requests_made += 1
                                self._record_status(
                                    getattr(m_resp, "status", 200))
                    except (BudgetExhausted, CircuitOpen):
                        raise        # Phase 86: stop instead of skipping
                    except Exception as e:
                        _log.debug("crawl page-layer fetch failed for %s: %s",
                                   m_base, e)
                        m_text, m_headers = "", {}
                    if m_text:
                        async for finding in self._crawl_page_layers(
                                m_base, m_text, m_headers, m_params,
                                method=m_method, data=m_data):
                            yield finding
            for f in mined_observations:
                yield f
