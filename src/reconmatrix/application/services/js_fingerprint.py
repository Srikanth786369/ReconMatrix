"""Shared, pure JavaScript-library fingerprinting by URL/filename (RetireJS-style).

Lives in the services layer because two places need it with no infrastructure coupling:
the ``js-libraries`` technology plugin (records libraries as ``Technology`` rows) and the
report aggregations (labels each JS file in the inventory with the library it serves).
"""

from __future__ import annotations

import re

# A version token as it appears in a script URL: after ``@``, ``/``, ``-`` or ``_``, a
# dotted number (``3.6.0``, ``1.11``, ``18.2.0-beta``). The pre-release suffix must be
# hyphen-prefixed so it never swallows the ``.min`` in ``jquery-3.6.0.min.js``.
_VERSION_RE = re.compile(r"[@/_-](\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)")

# (display name, category, filename/path pattern). Ordered most-specific first so
# "jquery-ui" and "angularjs" match before the generic "jquery"/"angular".
_JS_LIBRARIES: list[tuple[str, str, re.Pattern[str]]] = [
    ("jQuery UI", "JavaScript Library", re.compile(r"jquery[.\-]ui", re.I)),
    ("jQuery", "JavaScript Library", re.compile(r"\bjquery\b", re.I)),
    ("AngularJS", "JavaScript Framework", re.compile(r"angular(?:\.min)?\.js|angular-", re.I)),
    ("Angular", "JavaScript Framework", re.compile(r"@angular|\bng-app\b|polyfills[.\-]", re.I)),
    ("React", "JavaScript Framework", re.compile(r"\breact(?:-dom|-with-addons)?\b", re.I)),
    ("Vue.js", "JavaScript Framework", re.compile(r"\bvue(?:\.runtime|\.esm|\.global)?\b", re.I)),
    ("Next.js", "JavaScript Framework", re.compile(r"/_next/", re.I)),
    ("Nuxt.js", "JavaScript Framework", re.compile(r"/_nuxt/", re.I)),
    ("Ember.js", "JavaScript Framework", re.compile(r"\bember(?:\.min)?\.js\b", re.I)),
    ("Backbone.js", "JavaScript Library", re.compile(r"\bbackbone(?:\.min)?\.js\b", re.I)),
    ("Bootstrap", "UI Framework", re.compile(r"\bbootstrap\b", re.I)),
    ("Lodash", "JavaScript Library", re.compile(r"\blodash\b", re.I)),
    ("Underscore.js", "JavaScript Library", re.compile(r"\bunderscore\b", re.I)),
    ("Moment.js", "JavaScript Library", re.compile(r"\bmoment\b", re.I)),
    ("D3.js", "JavaScript Library", re.compile(r"\bd3(?:\.v\d+)?(?:\.min)?\.js\b", re.I)),
    ("Three.js", "JavaScript Library", re.compile(r"\bthree(?:\.min|\.module)?\.js\b", re.I)),
    ("GSAP", "JavaScript Library", re.compile(r"\bgsap\b|TweenMax|TweenLite", re.I)),
    ("Swiper", "JavaScript Library", re.compile(r"\bswiper(?:-bundle)?(?:\.min)?\.js\b", re.I)),
    ("Slick", "JavaScript Library", re.compile(r"\bslick(?:\.min)?\.js\b", re.I)),
    ("Chart.js", "JavaScript Library", re.compile(r"\bchart(?:\.min)?\.js\b|chartjs", re.I)),
    ("Popper.js", "JavaScript Library", re.compile(r"\bpopper(?:\.min)?\.js\b", re.I)),
    ("Handlebars", "JavaScript Library", re.compile(r"\bhandlebars(?:\.runtime)?", re.I)),
    ("Modernizr", "JavaScript Library", re.compile(r"\bmodernizr\b", re.I)),
    ("RequireJS", "JavaScript Library", re.compile(r"\brequire(?:\.min)?\.js\b", re.I)),
    ("Axios", "JavaScript Library", re.compile(r"\baxios(?:\.min)?\.js\b", re.I)),
    ("Font Awesome", "UI Framework", re.compile(r"\bfontawesome\b|font-awesome", re.I)),
]


def fingerprint_js_library(url: str) -> tuple[str, str, str | None] | None:
    """Return (name, category, version|None) for a recognized JS library URL, or None."""
    for name, category, pattern in _JS_LIBRARIES:
        if pattern.search(url):
            version_match = _VERSION_RE.search(url)
            return name, category, version_match.group(1) if version_match else None
    return None


# Path markers of third-party / bundler-runtime scripts whose *internal* strings (webpack
# module IDs, core-js polyfill shims, minified helper names) must not be mined as though
# they were the target's own routes. Deliberately conservative — it does NOT match a plain
# ``app.min.js`` / ``main.<hash>.js`` app bundle, which can legitimately hold real API
# calls; only clearly-vendored paths and named runtimes.
_VENDOR_PATH_MARKERS = re.compile(
    r"(?i)(?:"
    r"/node_modules/|/bower_components/|/vendors?[/._~-]|chunk-vendors|"
    r"/core-js|/polyfills?[/._~-]|regenerator-runtime|/runtime[.~]|webpack/bootstrap|"
    r"/babel[/._-]"
    r")"
)


def is_vendor_script(url: str) -> bool:
    """True if ``url`` is a recognised third-party library or a bundler/polyfill runtime.

    Endpoint extraction uses this to skip route/module mining for such files (their
    strings are library internals, not attack surface) while still scanning them for
    leaked secrets — a credential is worth reporting no matter which file leaks it.
    """
    return fingerprint_js_library(url) is not None or bool(_VENDOR_PATH_MARKERS.search(url))
