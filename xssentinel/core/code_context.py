"""Code projection: the parts of a document that can carry executable code.

Why this exists -- measured on a third-party lab (XSSMaze v0.3.0).  Its index
page is a 385,929-byte CATALOG of vulnerability classes: every category name
and description is rendered as text, so the page literally contains the words
``dangerouslySetInnerHTML``, ``v-html``, ``WebSocket`` and ``parseHTMLUnsafe``
inside ``<span class='desc'>`` elements.  None of them is inside a ``<script>``.
Our pattern-based page layers matched that prose and reported framework React
and Vue XSS, insecure WebSocket and Trusted Types findings -- on a page whose
only code is a client-side filter.  A catalog of XSS vocabulary is not a page
written in those frameworks, and neither is an admin UI, a framework error page,
or our own HTML report.

The projection keeps what can still be code -- tag markup and attribute values
(a real Vue template says ``<div v-html="x">``), plus the contents of
``<script>``/``<style>`` -- and blanks ordinary text and comment bodies to
spaces OF THE SAME LENGTH, so byte offsets and any pattern spanning tags stay
intact.  Dropping the text rather than deleting it is the point: a projection
that reflows the document would break patterns written against raw markup.
"""
from __future__ import annotations

import re

# Elements whose CONTENT is text the user sees, not code the browser runs.
# ``script``/``style`` are the inverse and are kept verbatim.
_TEXT_ONLY = {"textarea", "title", "xmp", "noscript", "template", "plaintext"}

# Svelte's raw-HTML sink is template syntax in a TEXT node:
# ``<div>{@html $store}</div>``.  It is not an attribute and not inside a
# <script>, so the ordinary-text rule below would blank it and make the
# framework layer blind to every raw Svelte template.  The framework layer
# opts in to keeping the directive only after it has positively detected
# Svelte markup on the page, so a docs page that merely shows the syntax in
# a <code> block stays silent.
_SVELTE_RAW_HTML = re.compile(r"\{@html\b[^}]*\}", re.IGNORECASE)


def _project_text(chunk: str, keep_svelte_raw_html: bool = False) -> str:
    """Blank ordinary text, optionally keeping Svelte ``{@html ...}`` syntax."""
    if not keep_svelte_raw_html or "{@html" not in chunk.lower():
        return re.sub(r"\S", " ", chunk)
    out: list[str] = []
    pos = 0
    for m in _SVELTE_RAW_HTML.finditer(chunk):
        out.append(re.sub(r"\S", " ", chunk[pos:m.start()]))
        out.append(m.group(0))
        pos = m.end()
    out.append(re.sub(r"\S", " ", chunk[pos:]))
    return "".join(out)


def _tag_end(html: str, start: int) -> int:
    """Index just past the tag beginning at ``start``, quote-aware.

    ``onclick="a>b"`` is one tag: an unquoted-aware scan would end at the first
    ``>`` and treat the rest of the attribute as text, which would blank real
    markup.  Quotes are tracked, and a quote is not a quote when escaped by a
    backslash inside it.
    """
    quote = ""
    i = start
    n = len(html)
    while i < n:
        c = html[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == ">":
            return i + 1
        i += 1
    return n


def _name_of(tag: str) -> str:
    m = re.match(r"<\s*/?\s*([a-zA-Z][a-zA-Z0-9:-]*)", tag)
    return m.group(1).lower() if m else ""


def code_projection(html: str, keep_svelte_raw_html: bool = False) -> str:
    """Return ``html`` with non-code text blanked to equal-length spaces."""
    if not html:
        return html
    out: list[str] = []
    i = 0
    n = len(html)
    open_code: str | None = None      # 'script' | 'style' while inside one
    open_text: str | None = None      # textarea/title/... while inside one
    while i < n:
        if html.startswith("<!--", i):
            # Checked BEFORE tag scanning: `<!-- ... -->` starts with '<', and a
            # generic tag scan would swallow it whole (its first '>' is the
            # comment's own terminator), leaving comment bodies unprojected.
            end = html.find("-->", i + 4)
            if end < 0:
                out.append("<!--" + " " * (n - i - 4))
                i = n
            else:
                out.append("<!--" + " " * (end - (i + 4)) + "-->")
                i = end + 3
            continue
        if html[i] == "<":
            end = _tag_end(html, i)
            tag = html[i:end]
            name = _name_of(tag)
            out.append(tag)
            if open_code is None and open_text is None:
                if name in ("script", "style") and not tag.startswith("</"):
                    open_code = name
                elif name in _TEXT_ONLY and not tag.startswith("</"):
                    open_text = name
            elif name == open_code and tag.startswith("</"):
                open_code = None
            elif name == open_text and tag.startswith("</"):
                open_text = None
            i = end
            continue
        # ordinary text between tags: kept only inside script/style
        nxt = html.find("<", i)
        nxt = n if nxt < 0 else nxt
        chunk = html[i:nxt]
        if open_code is not None:
            out.append(chunk)
        elif open_text is not None:
            out.append(" " * len(chunk))
        else:
            # Markup whitespace matters to some patterns; blank only non-space
            # characters so indentation and line structure are untouched.
            # Svelte ``{@html ...}`` is executable template syntax in text.
            out.append(_project_text(chunk, keep_svelte_raw_html))
        i = nxt
    return "".join(out)
