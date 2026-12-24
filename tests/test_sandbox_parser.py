"""Direct tests for xssentinel.core.sandbox_parser (Phase 256)."""
from __future__ import annotations

from xssentinel.core import sandbox_parser as sp


def test_decode_entities_named_and_numeric():
    assert sp.decode_entities("&amp;") == "&"
    assert sp.decode_entities("&lt;b&gt;") == "<b>"
    assert sp.decode_entities("&quot;x&apos;") == "\"x'"
    assert sp.decode_entities("&#65;") == "A"
    assert sp.decode_entities("&#x41;") == "A"
    assert sp.decode_entities("&#X41;") == "A"
    assert sp.decode_entities("&nbsp;") == "\u00a0"
    assert sp.decode_entities("&copy;") == "\u00a9"


def test_decode_entities_legacy_without_semicolon_and_unknown():
    assert sp.decode_entities("&amp") == "&"
    assert sp.decode_entities("&copy") == "\u00a9"
    assert sp.decode_entities("&notanentity;") == "&notanentity;"
    assert sp.decode_entities("a & b") == "a & b"
    assert sp.decode_entities("x&amp=y") == "x&=y"


def test_decode_entities_null_and_out_of_range_codepoints():
    assert sp.decode_entities("&#0;") == "\ufffd"
    assert sp.decode_entities("&#x110000;") == ""


def test_decode_entities_attribute_mode_does_not_break_plain_amp():
    assert sp.decode_entities("?a=1&b=2", in_attr=True) == "?a=1&b=2"
    assert sp.decode_entities("&lt;x&gt;", in_attr=True) == "<x>"


def test_adjust_foreign_attr_cases():
    assert sp._adjust_foreign_attr("attributename", "svg") == "attributeName"
    assert sp._adjust_foreign_attr("viewbox", "svg") == "viewBox"
    assert sp._adjust_foreign_attr("definitionurl", "mathml") == "definitionURL"
    assert sp._adjust_foreign_attr("xlink:href", "svg") == "xlink:href"
    assert sp._adjust_foreign_attr("id", "html") == "id"
    assert sp._adjust_foreign_attr("viewbox", "mathml") == "viewbox"


def _parse(html: str, fragment: bool = True):
    return sp._Parser(html, fragment=fragment).run()


def test_parser_basic_tree_and_entities_in_text():
    doc = _parse("<div id=x title='a&amp;b'>hi &amp; <b>bold</b></div>")
    assert doc.root.kind == "document"
    assert [c.name for c in doc.root.children] == ["div"]
    div = doc.root.children[0]
    assert div.ns == "html"
    assert div.attrs == [("id", "x"), ("title", "a&b")]
    kinds = [(c.kind, c.name) for c in div.walk()]
    assert kinds == [("text", "hi & "), ("element", "b"), ("text", "bold")]


def test_parser_void_element_takes_no_children():
    doc = _parse("<div><img src=x><span>after</span></div>")
    div = doc.root.children[0]
    assert [c.name for c in div.children] == ["img", "span"]
    assert div.children[0].children == []


def test_parser_rawtext_script_and_style():
    doc = _parse("<script>if (a < b && c > d) x</script><style>a>b{}</style>")
    script, style = doc.root.children
    assert script.name == "script" and style.name == "style"
    assert script.children[0].kind == "text"
    assert script.children[0].name == "if (a < b && c > d) x"
    assert style.children[0].name == "a>b{}"


def test_parser_rcdata_textarea_decodes_entities():
    doc = _parse("<textarea>&lt;b&gt;</textarea>")
    ta = doc.root.children[0]
    assert ta.name == "textarea"
    assert ta.children[0].kind == "text"
    assert ta.children[0].name == "<b>"


def test_parser_plaintext_consumes_everything_as_text():
    doc = _parse("<plaintext><b>x</b>")
    pt = doc.root.children[0]
    assert pt.name == "plaintext"
    assert len(pt.children) == 1
    assert pt.children[0].name == "<b>x</b>"


def test_parser_implicitly_closes_p_tag():
    doc = _parse("<p>one<p>two")
    assert [c.name for c in doc.root.children] == ["p", "p"]
    assert doc.root.children[0].children[0].name == "one"
    assert doc.root.children[1].children[0].name == "two"


def test_parser_foreign_content_and_integration_point():
    doc = _parse("<svg><foreignObject><div>x</div></foreignObject></svg>")
    svg = doc.root.children[0]
    assert svg.ns == "svg"
    fo = svg.children[0]
    assert fo.name == "foreignObject" and fo.ns == "svg"
    inner = fo.children[0]
    assert inner.name == "div" and inner.ns == "html"
    assert inner.children[0].name == "x"


def test_parser_table_gets_implied_tbody():
    doc = _parse("<table><tr><td>x</td></tr></table>")
    names = [c.name for c in doc.root.walk()]
    assert names == ["table", "tbody", "tr", "td", "x"]


def test_parser_comment_node_and_notes_field():
    doc = _parse("<!-- hello --><div>x</div>")
    assert doc.root.children[0].kind == "comment"
    assert doc.root.children[0].name == " hello "
    assert isinstance(doc.notes, list)
