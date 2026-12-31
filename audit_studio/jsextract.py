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
