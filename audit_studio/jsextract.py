"""Static JavaScript route / reference extraction.

Extracts endpoint references from JavaScript source and inline scripts without
ever executing the target's JavaScript. Recognizes common client-side patterns:
fetch/axios/XHR, router definitions, ``window.location``, template literals and
quoted path strings.
"""
from __future__ import annotations

import re
from typing import List

# fetch("/api/x"), axios.get("/x"), $.get("x")
_FETCH_RE = re.compile(
    r"(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\$\.(?:get|post|ajax)"
    r"|XMLHttpRequest|http(?:s)?\.(?:get|post))\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
    re.IGNORECASE,
)

# path-like string literals (start with / or ./ or https)
_PATH_STR_RE = re.compile(r"[\"'`](\/[A-Za-z0-9_\-./{}:]*)[\"'`]")

# window.location / location.href assignments
_LOC_RE = re.compile(
    r"(?:window\.)?location(?:\.(?:href|pathname|search))?\s*=\s*[\"'`]([^\"'`]+)[\"'`]",
    re.IGNORECASE,
)

# router.add / path: '/x'  / route('x')
_ROUTE_RE = re.compile(
    r"(?:route|path|url|add)\s*[:=]\s*[\"'`](\/[A-Za-z0-9_\-./{}]*)[\"'`]",
    re.IGNORECASE,
)

# graphql / api base references
_API_REF_RE = re.compile(
    r"[\"'`]((?:https?:)?\/?\/?[A-Za-z0-9_\-.]*(?:graphql|/api/|/rest/)[A-Za-z0-9_\-./{}]*)[\"'`]",
    re.IGNORECASE,
)

# template-literal interpolation often reveals parameterized routes
_TEMPLATE_RE = re.compile(r"[\"'`](/[A-Za-z0-9_\-./]*\$\{[^}]+\}[A-Za-z0-9_\-./]*)[\"'`]")

_SKIP_SUFFIXES = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webp",
)


def _looks_like_path(candidate: str) -> bool:
    c = candidate.strip()
    if not c or not (c.startswith("/") or c.startswith("./")):
        return False
    if c.lower().endswith(_SKIP_SUFFIXES):
        return False
    if len(c) > 500:
        return False
    # reject obviously non-path strings
    if any(ch in c for ch in ("\n", "\r")):
        return False
    return True


def extract_js_routes(js_text: str) -> List[str]:
    """Return a de-duplicated list of path-like endpoints referenced in JS."""
    found: List[str] = []
    if not js_text:
        return found

    patterns = (_FETCH_RE, _PATH_STR_RE, _LOC_RE, _ROUTE_RE, _API_REF_RE, _TEMPLATE_RE)
    for pattern in patterns:
        for m in pattern.finditer(js_text):
            cand = m.group(1).strip()
            if _looks_like_path(cand):
                found.append(cand)

    # de-dup preserving order
    seen = set()
    out = []
    for c in found:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def extract_inline_refs(js_text: str) -> List[str]:
    """Alias kept for clarity in the crawler: same as :func:`extract_js_routes`."""
    return extract_js_routes(js_text)


# --------------------------------------------------------------------------- #
# Parameter-name extraction
# --------------------------------------------------------------------------- #
# JavaScript frequently reveals parameter names that never appear in HTML
# markup: client-side routers, URLSearchParams, framework request objects and
# route templates all reference the names the server expects. These patterns
# capture those names so injection testing can exercise custom parameters
# collected purely from static analysis (JavaScript is never executed).

# getQueryVariable("x"), getQueryParam("x"), getParam("x"), getUrlParam("x")
_JS_GETTER_RE = re.compile(
    r"\b(?:getQueryVariable|getQueryParam|getUrlParam|getParam|"
    r"getSearchParam|getURLParam)\s*\(\s*[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]",
    re.IGNORECASE,
)

# .get("x") — URLSearchParams.get / query.get / params.get / form.get
_JS_DOT_GET_RE = re.compile(
    r"\.(?:get|param|search)\s*\(\s*[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]",
    re.IGNORECASE,
)

# req.query.x / req.body.x / req.params.x  (Express / Connect style)
_JS_REQ_DOT_RE = re.compile(
    r"\breq(?:uest)?\.(?:query|body|params|body)\.([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)

# req.query['x'] / req.params["x"] / req.body['x']
_JS_REQ_INDEX_RE = re.compile(
    r"\breq(?:uest)?\.(?:query|body|params)\s*\[\s*[\"'`]"
    r"([A-Za-z_][A-Za-z0-9_]*)[\"'`]",
    re.IGNORECASE,
)

# framework params: $routeParams.x, $stateParams.x, routeParams.x, route.params.x
_JS_FRAMEWORK_RE = re.compile(
    r"(?:\$?routeParams|\$?stateParams|route\.params|params)\."
    r"([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)

# template-literal interpolation inside route strings: /api/${id} -> id
_JS_TEMPLATE_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# query strings embedded in JS string literals: "?id=" or "/x?id=" or 'q='
_JS_QUERY_IN_STRING_RE = re.compile(
    r"[\"'`](?:[^\"'`]*?)[?&]([A-Za-z_][A-Za-z0-9_]*)\s*=",
    re.IGNORECASE,
)

# Names that are almost certainly JS locals/callbacks/keywords rather than
# request parameters; excluding them keeps the candidate set clean and FP-free.
_JS_NOISE = {
    "e", "ev", "evt", "t", "el", "elem", "self", "ctx", "i", "j", "k",
    "cb", "fn", "func", "callback", "resolve", "reject", "data", "res",
    "req", "request", "response", "err", "error", "options", "opts", "args",
    "arg", "obj", "o", "x", "y", "z", "v", "val", "value", "key", "keys",
    # JS keywords / literals frequently matched inside minified library code
    "null", "undefined", "true", "false", "this", "that", "new", "function",
    "return", "typeof", "instanceof", "length", "constructor", "prototype",
    "undefined", "window", "document", "console", "global", "module",
}


def extract_js_params(js_text: str) -> List[str]:
    """Return de-duplicated parameter names referenced in JavaScript source.

    Captures names from common client-side patterns (URLSearchParams getters,
    framework request/params accessors, route templates and query strings
    embedded in string literals). JavaScript is never executed — this is
    static analysis only. Names that look like JS locals/callbacks/keywords
    and single-character minified-library names are filtered out to keep the
    candidate set precise (real single-letter params like ``q`` are still
    covered by the reflection probe on the target endpoint).
    """
    if not js_text:
        return []
    patterns = (
        _JS_GETTER_RE,
        _JS_DOT_GET_RE,
        _JS_REQ_DOT_RE,
        _JS_REQ_INDEX_RE,
        _JS_FRAMEWORK_RE,
        _JS_TEMPLATE_VAR_RE,
        _JS_QUERY_IN_STRING_RE,
    )
    found: List[str] = []
    seen = set()
    for pattern in patterns:
        for m in pattern.finditer(js_text):
            name = m.group(1)
            # Single-character names are minified-library noise (e.g. 'a',
            # 'c', 'l' from jQuery/Bootstrap); real single-letter params are
            # recovered by the reflection probe, so drop them here.
            if not name or len(name) < 2 or name in _JS_NOISE:
                continue
            if name not in seen:
                seen.add(name)
                found.append(name)
    return found
