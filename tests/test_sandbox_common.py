"""Direct tests for xssentinel.core.sandbox_common (Phase 256)."""
from __future__ import annotations

from xssentinel.core import sandbox_common as sc


def test_element_classification_tables_cover_key_tags():
    assert "script" in sc.NO_ESCAPE_TEXT and "plaintext" in sc.NO_ESCAPE_TEXT
    assert "noscript" in sc.NO_ESCAPE_TEXT
    assert "img" in sc.VOID and "br" in sc.VOID and "input" in sc.VOID
    assert "div" not in sc.VOID
    assert "foreignObject".lower() in sc.SVG_HTML_INTEGRATION
    assert "mtext" in sc.MATHML_TEXT_INTEGRATION
    assert "annotation-xml" in sc.MATHML_TEXT_INTEGRATION


def test_node_append_walk_get_and_has_attr():
    root = sc.Node("element", "div")
    child = sc.Node("element", "span")
    text = sc.Node("text", "hello")
    root.append(child)
    child.append(text)
    assert child.parent is root
    assert text.parent is child
    assert list(root.walk()) == [child, text]

    child.attrs = [("Id", "main"), ("data-X", "1")]
    assert child.get("id") == "main"
    assert child.get("ID") == "main"
    assert child.get("missing") is None
    assert child.has_attr("DATA-x") is True
    assert child.has_attr("missing") is False


def test_node_repr_shapes():
    el = sc.Node("element", "div")
    text = sc.Node("text", "<x>")
    comment = sc.Node("comment", "note")
    el.append(text)
    assert repr(el) == "<div>"
    assert repr(text) == "#text('&lt;x&gt;')"
    assert repr(comment) == "<!--'note'-->"


def test_doc_defaults_and_custom_notes():
    root = sc.Node("document")
    d1 = sc.Doc(root)
    assert d1.root is root and d1.notes == []
    d2 = sc.Doc(root, ["dropped"])
    assert d2.notes == ["dropped"]
    d1.notes.append("x")
    assert d2.notes == ["dropped"]


def test_serialize_text_escapes_in_normal_html_parent():
    div = sc.Node("element", "div")
    t = sc.Node("text", "a & b < c > d \u00a0")
    div.append(t)
    assert sc.serialize_text(t) == "a &amp; b &lt; c &gt; d &nbsp;"


def test_serialize_text_is_verbatim_in_html_no_escape_elements():
    for name in ("script", "style", "xmp", "iframe", "plaintext", "noscript"):
        el = sc.Node("element", name)
        t = sc.Node("text", "<img src=x onerror=1> & raw")
        el.append(t)
        assert sc.serialize_text(t) == "<img src=x onerror=1> & raw", name


def test_serialize_text_escapes_inside_foreign_content():
    svg = sc.Node("element", "svg", ns="svg")
    t = sc.Node("text", "<x> & y")
    svg.append(t)
    assert sc.serialize_text(t) == "&lt;x&gt; &amp; y"


def test_serialize_text_no_escape_requires_html_namespace():
    # A <script> element inside SVG is foreign, not an HTML raw-text script.
    svg = sc.Node("element", "svg", ns="svg")
    script = sc.Node("element", "script", ns="svg")
    t = sc.Node("text", "<b>")
    script.append(t)
    svg.append(script)
    assert sc.serialize_text(t) == "&lt;b&gt;"
