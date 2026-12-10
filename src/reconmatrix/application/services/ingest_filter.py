"""Ingestion hygiene — the single validation seam between raw tool output and the
database.

Every URL-collection plugin (gau/katana/waybackurls/waymore) streams lines of raw tool
output that are *mostly* URLs but also contain diagnostics the tools print to the same
stream: log lines, warnings, stack traces, and — for crawlers that peek into inline
scripts — raw JavaScript fragments and bundler artifacts (``module.exports = …``,
``__webpack_require__``, ``core-js`` polyfill shims). If any of those reach the ``url``
table they become phantom "attack surface": URLs that were never real, inflating every
counter and burying the findings that matter. This module is where they are rejected,
once, so no collector has to re-implement the guard (and so they can't drift apart).

The pipeline for one raw line is: **strip → reject obvious tool-noise → normalize →
validate host → reject illegal characters → construct the domain model**. Deduplication
happens downstream in the repository upsert (the normalized URL is the unique key), which
is why canonicalization must run *before* the model is built.

Design note — why the host check does the heavy lifting: none of the noise classes above
parse to a URL with a real host. ``module.exports = require('core-js')`` normalizes to a
host-less ``http:///module.exports…``; ``[INF] crawled …`` and ``panic: runtime error``
either produce an empty host or an unsupported scheme. So requiring a syntactically valid
hostname (or IP) rejects them all — *without* the false positives a keyword blocklist
would cause (a genuine ``https://cdn.example.com/node_modules/core-js/index.js`` is a real,
collectable URL and must be kept, even though the string contains ``core-js``). The
keyword-based :func:`looks_like_tool_noise` predicate is therefore reserved for bare
endpoint *values* extracted from JS bodies (paths with no host of their own), never
applied to full collected URLs.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from urllib.parse import urlsplit

from reconmatrix.application.services.normalizer import is_valid_hostname, normalize_url
from reconmatrix.core.domain.url import URL

# Characters that are excluded from a valid URI (RFC 3986 "unwise"/excluded set: space and
# other control whitespace, quotes, angle brackets, backslash, caret, backtick, braces,
# pipe). Sub-delims that ARE legal in URLs — parentheses, ``[`` ``]``, ``'`` ``!`` ``*``
# ``+`` ``,`` ``;`` ``=`` ``$`` ``&`` — are deliberately absent so real URLs that use them
# (e.g. ``/wiki/Example_(disambiguation)``) survive. A normalized URL containing one of
# these is a log line or source fragment that happened to start with a valid host.
_URL_ILLEGAL_CHARS = re.compile(r"""[\s"<>\\^`{}|]""")

# --- URL de-mangling (items 10, 11, 16): decode entities, split merges, strip junk -----
#
# Archive/JS sources (gau/waybackurls/waymore/katana) frequently glue two URLs together —
# ``https://a/blog/&quot;https://b/x`` — and HTML-encode the delimiters (``&quot;`` → ``"``,
# ``&amp;`` → ``&``, ``&#39;`` → ``'``). The old pipeline let both through: the entity form
# merged into one malformed row, and the raw-quote form was silently dropped. The three
# helpers below fix that *before* normalization: decode a safe entity whitelist, split at an
# embedded scheme that a delimiter glued on, and strip surrounding punctuation — so every
# emitted URL is exactly one clean, independently-validated record.

# Named entities decoded on ingest. A trailing ``;`` is REQUIRED (the regex enforces it) so
# a query param like ``?&sect=1`` is never corrupted by the legacy semicolon-less forms that
# ``html.unescape`` would mangle. Only delimiter/structural characters are whitelisted.
_NAMED_ENTITIES = {
    "quot": '"', "apos": "'", "amp": "&", "lt": "<", "gt": ">",
    "sol": "/", "grave": "`", "bsol": "\\", "num": "#", "commat": "@",
}
_ENTITY_RE = re.compile(r"&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z][A-Za-z0-9]{1,10}));")

# A URL boundary inside a raw line: an embedded ``http(s)://`` that a delimiter (quote,
# comma, angle bracket, backtick, pipe, backslash, or whitespace) glued onto the end of the
# previous URL. A scheme preceded by ``=``/``?``/``&``/``/`` etc. (a redirect or proxy
# parameter that legitimately embeds a target URL) is deliberately NOT a boundary, so such
# URLs are never torn apart. Entities are decoded first, so ``&quot;https://`` splits here.
_EMBEDDED_SCHEME_RE = re.compile(r"(?i)https?://")
# Percent-encoded delimiters a scraper left glued in front of the next URL
# (``…/a%22https://b``): ", ', <, >, space, backtick.
_ENCODED_DELIMITERS = ("%22", "%27", "%3c", "%3e", "%20", "%60")


def _split_merged_urls(text: str) -> list[str]:
    """Split a decoded line into URL segments at every merge boundary.

    Always a boundary: an embedded scheme right after a delimiter (quote, comma, bracket,
    backtick, pipe, backslash, whitespace). Additionally, only
    while still in the *path* of the current segment (no ``?`` yet): a scheme glued straight
    onto an alphanumeric (``…/ahttps://b``), a ``;``, or a percent-encoded delimiter
    (``…/a%22https://b``, the encoded delimiter is dropped). Inside a query string an embedded
    scheme is a parameter value (``?url=https://…``, ``?q=gethttps://…``) and is never split.
    """
    pieces: list[str] = []
    start = 0
    for match in _EMBEDDED_SCHEME_RE.finditer(text):
        i = match.start()
        if i <= start:
            continue
        prev = text[i - 1]
        in_path = "?" not in text[start:i]
        cut = i
        if prev in " \t\r\n\"'`<>,|\\":
            boundary = True
        elif in_path and text[i - 3 : i].lower() in _ENCODED_DELIMITERS:
            boundary, cut = True, i - 3
        else:
            boundary = in_path and (prev.isalnum() or prev == ";")
        if boundary:
            pieces.append(text[start:cut])
            start = i
    pieces.append(text[start:])
    return pieces

# Punctuation a real URL never starts with (safe to strip from the left of a segment).
_LEADING_JUNK = "\"'`<>,;|\\([{ \t\r\n "
# Trailing punctuation always safe to strip. Closing brackets are handled separately
# (balanced-aware) so ``/wiki/Example_(disambiguation)`` keeps its trailing ``)``.
_TRAILING_JUNK = "\"'`<>,;|\\ \t\r\n "


def _decode_url_entities(text: str) -> str:
    """Decode the whitelisted HTML entities archive sources encode delimiters as, so a
    ``&quot;``/``&amp;``/``&#39;`` merge becomes a real ``"``/``&``/``'`` the splitter and
    junk-stripper can act on. Unknown/legacy semicolon-less forms are left untouched."""

    def _replace(match: re.Match[str]) -> str:
        dec, hexd, name = match.group(1), match.group(2), match.group(3)
        if name is not None:
            return _NAMED_ENTITIES.get(name.lower(), match.group(0))
        try:
            codepoint = int(dec) if dec is not None else int(hexd, 16)
        except (ValueError, TypeError):
            return match.group(0)
        return chr(codepoint) if 0 <= codepoint <= 0x10FFFF else match.group(0)

    return _ENTITY_RE.sub(_replace, text)


def _strip_url_junk(segment: str) -> str:
    """Trim delimiter punctuation from both ends of a URL segment. Closing brackets are
    removed only when unbalanced, so a trailing ``)`` that is part of the path survives."""
    # Closing bracket -> its opener; a trailing closer is stripped only when unbalanced.
    closers = {")": "(", "]": "[", "}": "{"}
    stripped = segment.strip().lstrip(_LEADING_JUNK)
    while stripped:
        last = stripped[-1]
        opener = closers.get(last)
        if last in _TRAILING_JUNK or (
            opener is not None and stripped.count(last) > stripped.count(opener)
        ):
            stripped = stripped[:-1]
        else:
            break
    return stripped

# Leading markers of a diagnostic line emitted by Go/Python tooling (nuclei/httpx/katana/
# ffuf-style ``[INF]``/``[WRN]`` banners, ``time=…``/``level=…``/``msg=…`` structured logs,
# ``warning:``/``error:``/``panic:``/``fatal:`` messages, and ``Traceback``/`` at `` stack
# frames). Anchored, so it only fires on lines that *begin* as diagnostics.
_NOISE_PREFIX = re.compile(
    r"""^(?:
        \[                                                   # [INF] / [WRN] / [error]
        | time=| level=| msg=                                # structured log fields
        | (?:warn|warning|error|err|fatal|panic|info|debug|trace|notice)[:=\s]
        | traceback\b                                        # python traceback header
        | \s*at\s                                            # JS/Java stack frame
    )""",
    re.I | re.X,
)

# Substrings that only occur in JavaScript source / bundler output, never in a meaningful
# endpoint path. Used to reject fragments a JS extractor might otherwise treat as routes.
_JS_ARTIFACT_TOKENS = (
    "module.exports",
    "__webpack",
    "webpackjsonp",
    "webpack_require",
    "core-js",
    "regenerator",
    "polyfill",
    "=>",
    "function(",
    "function (",
    "){",
    "});",
    "return ",
    "typeof ",
    "prototype.",
    "undefined",
)


def _is_valid_host(host: str) -> bool:
    """A host is ingestible if it is a well-formed dotted hostname or a literal IP."""
    if not host:
        return False
    if is_valid_hostname(host):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _clean_candidate(candidate: str, source_plugin: str) -> URL | None:
    """Normalize + validate a single already-de-mangled URL candidate, or ``None`` if it is
    not a real collectable URL (empty, non-http(s), host-less garbage, or still carrying an
    illegal character such as an internal space)."""
    if not candidate:
        return None
    try:
        normalized = normalize_url(candidate)
    except ValueError:
        # Non-http(s) scheme (ftp:/mailto:/javascript:) or an unparseable value such as
        # ``warning: …`` whose leading token looks like a scheme.
        return None
    if _URL_ILLEGAL_CHARS.search(normalized):
        return None
    if not _is_valid_host(urlsplit(normalized).hostname or ""):
        return None
    return URL.from_raw(candidate, normalized, source_plugin)


def iter_clean_urls(raw_line: str, source_plugin: str) -> Iterator[URL]:
    """Yield **every** real collectable URL in one raw output line (items 10, 11, 16).

    A single archive/JS line often holds more than one URL glued together with an
    HTML-encoded delimiter (``…/blog/&quot;https://cdn…/x``). The pipeline is: decode the
    safe entity whitelist → split at each merge boundary → strip surrounding punctuation →
    normalize + validate each piece independently. Two URLs are therefore never merged into
    one malformed row, and each emitted URL is exactly one clean record.

    Deliberately does not consult :func:`looks_like_tool_noise`: on a full URL the host and
    illegal-character checks are both sufficient and safer — a keyword match on
    ``core-js``/``polyfill`` would wrongly drop legitimate URLs that merely *serve* such a
    file.
    """
    if not raw_line.strip():
        return
    decoded = _decode_url_entities(raw_line.strip())
    for segment in _split_merged_urls(decoded):
        url = _clean_candidate(_strip_url_junk(segment), source_plugin)
        if url is not None:
            yield url


def clean_url(raw_line: str, source_plugin: str) -> URL | None:
    """Validate one raw output line into a :class:`URL`, or ``None`` if it holds no real
    collectable URL. Back-compatible single-URL view of :func:`iter_clean_urls` (returns the
    first URL when a line turns out to hold several)."""
    return next(iter_clean_urls(raw_line, source_plugin), None)


def urls_from_lines(
    lines: Iterable[str],
    source_plugin: str,
    *,
    failures: list[str] | None = None,
) -> Iterator[URL]:
    """Stream validated URLs from raw tool-output lines. The shared body of every
    URL-collection plugin's ``parse`` — one hygiene pipeline, not four copies. One line may
    yield several URLs (a merged pair is split, item 10).

    When a ``failures`` list is supplied, any line that *looks* like it carried a URL (holds
    a ``://``) yet produced none is appended to it — the parser-failure channel (item 10),
    kept separate from ordinary tool-noise lines so genuine malformed URLs aren't lost
    silently.
    """
    for line in lines:
        produced = False
        for url in iter_clean_urls(line, source_plugin):
            produced = True
            yield url
        if failures is not None and not produced and "://" in line:
            failures.append(line.strip())


# A rooted path whose first segment is a single letter followed by ``.`` — the shape of a
# minified property access (``/t.default``, ``/e.exports``, ``/n.p``), never a real route.
_MINIFIED_ACCESS_RE = re.compile(r"^/[A-Za-z]\.[A-Za-z]")
_ABSOLUTE_ENDPOINT_SCHEMES = ("http://", "https://", "ws://", "wss://")


def is_meaningful_endpoint(value: str) -> bool:
    """True if a string extracted from a JavaScript body is a real route/endpoint worth
    recording — as opposed to a minified-variable access (``/t.default``), a one-character
    token (``/n``), an all-numeric fragment, or tool noise.

    Absolute http(s)/ws(s) endpoints are kept as-is. Otherwise the value must be a rooted
    path (``/…``, not protocol-relative ``//…``) of a plausible length, carrying real
    alphabetic content and not shaped like minified member access.
    """
    candidate = value.strip()
    if not candidate or looks_like_tool_noise(candidate):
        return False
    if candidate.startswith(_ABSOLUTE_ENDPOINT_SCHEMES):
        return True
    if not candidate.startswith("/") or candidate.startswith("//"):
        return False
    if len(candidate) < 4:  # "/", "/a", "/ab" — too short to be a meaningful route
        return False
    if _MINIFIED_ACCESS_RE.match(candidate):
        return False
    return any(char.isalpha() for char in candidate)


def looks_like_tool_noise(text: str) -> bool:
    """True if ``text`` is a diagnostic line or JavaScript/bundler fragment rather than a
    meaningful value. Applied to bare endpoint strings pulled out of JS bodies (which have
    no host to validate), so extraction never records ``module.exports`` or a stack frame
    as an "endpoint". Not for full URLs — see :func:`clean_url`."""
    stripped = text.strip()
    if not stripped:
        return True
    if _NOISE_PREFIX.search(stripped):
        return True
    lowered = stripped.lower()
    return any(token in lowered for token in _JS_ARTIFACT_TOKENS)
