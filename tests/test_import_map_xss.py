"""Direct regression tests for xssentinel.core.import_map_xss.

Phase 255: this module had zero direct test references before.  Covers the
static Import Map checks: insecure origins, cross-origin entries, invalid
JSON, multiple maps, maps placed after module scripts, and user-controlled
reflection (including extra_markers supplied separately from the URL).
"""
from __future__ import annotations

import json

from xssentinel.core import import_map_xss as im


def _map_html(imports: dict, scopes: dict | None = None) -> str:
    payload: dict = {"imports": imports}
    if scopes is not None:
        payload["scopes"] = scopes
    return (
        '<script type="importmap">'
        + json.dumps(payload)
        + "</script>"
    )


def test_no_import_map_is_clean():
    res = im.analyze_page("<html><body>plain</body></html>",
                          "https://app.example/")
    assert res["import_maps"] == []
    assert res["insecure_origins"] == []
    assert res["cross_origin_entries"] == []
    assert res["multiple_maps"] is False
    assert res["map_after_module"] is False
    assert res["user_controlled"] is False
    assert res["violations"] == []


def test_none_input_is_clean():
    res = im.analyze_page(None, "")
    assert res["import_maps"] == []
    assert res["violations"] == []


def test_same_origin_and_relative_entries_have_no_violations():
    html = _map_html({
        "react": "/vendor/react.js",
        "local": "https://app.example/vendor/app.js",
        "bare": "lodash",
    })
    res = im.analyze_page(html, "https://app.example/page")
    assert res["insecure_origins"] == []
    assert res["cross_origin_entries"] == []
    assert res["violations"] == []
    assert res["multiple_maps"] is False
    assert res["map_after_module"] is False


def test_insecure_http_entry_is_flagged():
    res = im.analyze_page(
        _map_html({"react": "http://cdn.example/react.js"}),
        "https://app.example/",
    )
    assert res["insecure_origins"] == [
        {"key": "react", "url": "http://cdn.example/react.js"}
    ]
    types = [v["type"] for v in res["violations"]]
    assert types.count("import_map_insecure_origin") == 1


def test_cross_origin_https_entry_is_flagged():
    res = im.analyze_page(
        _map_html({"react": "https://cdn.other.example/react.js"}),
        "https://app.example/",
    )
    assert res["cross_origin_entries"] == [
        {"key": "react", "url": "https://cdn.other.example/react.js"}
    ]
    types = [v["type"] for v in res["violations"]]
    assert types.count("import_map_cross_origin") == 1
    # http:// cross-origin hits both checks
    both = im.analyze_page(
        _map_html({"react": "http://cdn.other.example/react.js"}),
        "https://app.example/",
    )
    both_types = [v["type"] for v in both["violations"]]
    assert both_types.count("import_map_insecure_origin") == 1
    assert both_types.count("import_map_cross_origin") == 1


def test_scope_entries_only_record_insecure_origins():
    html = _map_html(
        {"react": "/vendor/react.js"},
        scopes={"https://app.example/legacy/": {"legacy": "http://old.example/l.js"}},
    )
    res = im.analyze_page(html, "https://app.example/")
    assert res["insecure_origins"] == [
        {"key": "legacy", "url": "http://old.example/l.js",
         "scope": "https://app.example/legacy/"}
    ]
    # Scope http:// entries are recorded in insecure_origins; the violation
    # list intentionally only aggregates top-level import entries.
    assert [v["type"] for v in res["violations"]] == []


def test_invalid_json_map_is_reported_not_crashed():
    res = im.analyze_page(
        '<script type="importmap">{not valid json</script>',
        "https://app.example/",
    )
    assert len(res["import_maps"]) == 1
    assert res["import_maps"][0]["valid"] is False
    assert res["violations"][0]["type"] == "import_map_invalid_json"
    assert res["violations"][0]["severity"] == "medium"


def test_non_dict_json_is_invalid():
    res = im.analyze_page(
        '<script type="importmap">["https://cdn.example/x.js"]</script>',
        "https://app.example/",
    )
    assert res["import_maps"][0]["valid"] is False
    assert res["violations"][0]["type"] == "import_map_invalid_json"


def test_multiple_import_maps_flagged():
    html = _map_html({"react": "/a.js"}) + _map_html({"vue": "/b.js"})
    res = im.analyze_page(html, "https://app.example/")
    assert len(res["import_maps"]) == 2
    assert res["multiple_maps"] is True
    assert "import_map_multiple" in [v["type"] for v in res["violations"]]


def test_import_map_after_module_script_flagged():
    after = ('<script type="module">import "react";</script>'
             + _map_html({"react": "/vendor/react.js"}))
    res = im.analyze_page(after, "https://app.example/")
    assert res["map_after_module"] is True
    assert "import_map_after_module" in [v["type"] for v in res["violations"]]

    before = (_map_html({"react": "/vendor/react.js"})
              + '<script type="module">import "react";</script>')
    res2 = im.analyze_page(before, "https://app.example/")
    assert res2["map_after_module"] is False
    assert "import_map_after_module" not in [v["type"] for v in res2["violations"]]


def test_user_controlled_via_page_url_query_value():
    html = _map_html({"user": "evilpayload123"})
    res = im.analyze_page(html, "https://app.example/?q=evilpayload123")
    assert res["user_controlled"] is True
    high = [v for v in res["violations"]
            if v["type"] == "import_map_user_controlled"]
    assert len(high) == 1
    assert high[0]["severity"] == "high"
    assert "evilpayload123" in high[0]["evidence"]


def test_user_controlled_via_extra_markers_dict_and_list():
    html = _map_html({"user": "marker-from-params"})
    res = im.analyze_page(html, "https://app.example/",
                          extra_markers={"q": "marker-from-params"})
    assert res["user_controlled"] is True

    res2 = im.analyze_page(html, "https://app.example/",
                           extra_markers=["other", "marker-from-params"])
    assert res2["user_controlled"] is True

    res3 = im.analyze_page(html, "https://app.example/",
                           extra_markers={"q": "absent"})
    assert res3["user_controlled"] is False


def test_short_markers_are_ignored_to_avoid_false_positives():
    html = _map_html({"user": "ab"})
    res = im.analyze_page(html, "https://app.example/?q=ab",
                          extra_markers={"q": "ab"})
    assert res["user_controlled"] is False
    assert "import_map_user_controlled" not in [v["type"] for v in res["violations"]]


def test_cross_origin_without_page_url_and_empty_resource_urls():
    # Absolute URL with no page_url counts as cross-origin; empty/relative
    # resource URLs are treated as same-origin.
    res = im.analyze_page(
        _map_html({"a": "https://cdn.example/a.js", "b": "", "c": "/local.js"}),
        "",
    )
    assert res["cross_origin_entries"] == [
        {"key": "a", "url": "https://cdn.example/a.js"}
    ]
    assert res["insecure_origins"] == []


def test_non_string_entries_and_malformed_scopes_are_ignored():
    html = _map_html(
        {"ok": "/ok.js", "num": 123, "none": None, "obj": {"u": "/x"}},
        scopes={
            "https://app.example/": "not-a-dict",
            "https://app.example/sub/": {"bad": 42, "good": "/g.js"},
        },
    )
    res = im.analyze_page(html, "https://app.example/")
    assert res["import_maps"][0]["valid"] is True
    assert res["insecure_origins"] == []
    assert res["cross_origin_entries"] == []
    assert res["violations"] == []


def test_non_dict_imports_and_scopes_are_tolerated_without_crashing():
    # Valid JSON object, but wrong types for imports/scopes and scope values.
    # Before Phase 257 this raised AttributeError / TypeError inside the scan.
    html = ('<script type="importmap">'
            '{"imports": ["not-a-dict"], '
            '"scopes": {"https://app.example/": ["not-a-dict"]}}'
            "</script>")
    res = im.analyze_page(html, "https://app.example/")
    assert res["import_maps"][0]["valid"] is True
    assert res["insecure_origins"] == []
    assert res["cross_origin_entries"] == []
    assert res["violations"] == []

    scope_bad = ('<script type="importmap">'
                 '{"imports": {}, "scopes": ["not-a-dict"]}'
                 "</script>")
    res2 = im.analyze_page(scope_bad, "https://app.example/")
    assert res2["violations"] == []


def test_malformed_query_and_extra_markers_do_not_crash(monkeypatch):
    html = _map_html({"user": "safe"})

    def _boom(*a, **kw):
        raise RuntimeError("parse_qs failed")

    monkeypatch.setattr(im, "parse_qs", _boom)

    class _BadMarkers(dict):
        def items(self):
            raise RuntimeError("items failed")

    res = im.analyze_page(html, "https://app.example/?q=long-enough",
                          extra_markers=_BadMarkers(q="long-enough"))
    assert res["user_controlled"] is False
    assert res["violations"] == []


def test_build_poc_html_variants():
    uc = im.build_poc_html("https://app.example/",
                           "import_map_user_controlled")
    assert '<script type="importmap">' in uc
    assert "evil.example.com" in uc
    assert '<script type="module">' in uc

    xo = im.build_poc_html("https://app.example/",
                           "import_map_cross_origin",
                           "https://cdn.other.example/lib.js")
    assert "https://cdn.other.example/lib.js" in xo
    assert "no integrity protection" in xo

    generic = im.build_poc_html("https://app.example/", "import_map_multiple")
    assert "import_map_multiple" in generic
    assert "importmap" in generic
