"""What kind of document did we just scan?

Layer judgement depends on it.  A JavaScript resource and an HTML page can
contain the same string -- ``location.href =`` -- and mean different things:
in a page it is behaviour the browser will run in this origin, in a bundle it
is one branch of one function that may never execute here at all.  Response
headers are the other half: page-policy claims (Content-Security-Policy,
Trusted Types) are answered by the *document*'s headers, and a ``.js``
response simply does not have them, so "no policy" on a script is guaranteed
to be true and tells nothing.

Measured on OWASP Juice Shop 20.2.0 (docs/OPTIMIZATION.md 1.5): the crawler
legitimately fetches ``/main.js``, ``/scripts.js`` and the Angular chunks, and
every page-shaped static layer fired on them.

Two rules, in this order:

  1. the response's media type, when it says so (a ``.js`` URL that answers
     ``text/html`` is an error page, not a bundle);
  2. otherwise the URL's extension -- the API and the offline paths do not
     always have a header to consult.
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlparse, urlsplit

#: Media types that mean "this document is code, not a page".
SCRIPT_MEDIA_TYPES = frozenset({
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-ecmascript",
    "text/javascript",
    "text/ecmascript",
    "text/jscript",
    "text/livescript",
})

#: ... and the extensions we trust when no header spoke up.
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs")


def is_script_document(url: str, content_type: str = "") -> bool:
    """True when the scanned document is a JavaScript resource.

    ``content_type`` wins when it names a media type: ``text/html`` on a
    ``.js`` URL (an error page, a WAF interstitial) is a page, and
    ``application/javascript`` on a path-less route is still a script.
    """
    media = (content_type or "").split(";")[0].strip().lower()
    if media in SCRIPT_MEDIA_TYPES:
        return True
    if media:
        return False
    try:
        path = (urlparse(url).path or "").lower()
    except ValueError:
        return False
    return path.endswith(SCRIPT_SUFFIXES)


def _url_document_key(url: str):
    """Comparable identity of the *document* a URL addresses.

    Fragment is deliberately excluded (HTTP never sends it).  Trailing slash
    is normalised so ``/a`` -> ``/a/`` is still the same document; query
    parameters are compared as a sorted multiset so encoding/order noise does
    not look like a new navigation, while dropping or adding a parameter does.
    """
    p = urlsplit(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    path = "/" + "/".join(seg for seg in (p.path or "/").split("/") if seg)
    path = path.rstrip("/") or "/"
    query = tuple(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return scheme, host, port, path, query


def is_cross_document_redirect(requested_url: str, final_url: str) -> bool:
    """True when following a redirect landed on a different HTTP document.

    A scanner requests ``/redirect/level1/?query=/``, gets ``302 Location: /``
    and ``requests``/``aiohttp`` transparently return the landing page at
    ``/``.  Analysing that landing page and attributing its DOM/framework/
    Trusted-Types findings to the redirect URL is a cross-document
    misattribution (measured on XSSMaze redirect-level1..4 controls).

    Same-document redirects (trailing slash, query parameter order) are not
    flagged; a changed path, query value, host or port is.
    """
    if not requested_url or not final_url:
        return False
    try:
        a = _url_document_key(requested_url)
        b = _url_document_key(final_url)
    except Exception:
        return False
    if a == b:
        return False
    # An http->https upgrade of the same host/path/query is the same logical
    # document; do not drop page-level layers just because the site forces TLS.
    if (a[0] == "http" and b[0] == "https" and a[1] == b[1]
            and a[2] in (None, 80) and b[2] in (None, 443)
            and a[3] == b[3] and a[4] == b[4]):
        return False
    return True
