"""Unified injection payload library.

Generates a large, genuinely distinct set of **non-executable canary** test
definitions covering four injection/reflection categories:

  - ``xss``              — HTML / attribute / script injection canaries
  - ``ssrf``             — server-side request forgery URL probes
  - ``path_traversal``   — directory traversal sequence probes
  - ``js_execution``     — JavaScript-context execution canaries

Every case combines a category, a wrapper template, an encoding representation
and a unique canary marker, so per-parameter coverage accounting is meaningful.
Payloads contain only safe canary markers — no executable code is produced or
executed. They are delivered as parameter values and the response is observed
passively (reflection / status / error signatures).

The default library holds well over 10,000 distinct cases.
"""
from __future__ import annotations

from html import escape as _html_escape
from typing import Callable, Dict, List
from urllib.parse import quote

# --------------------------------------------------------------------------- #
# Encodings
# --------------------------------------------------------------------------- #
ENCODINGS = (
    "plain",
    "url",
    "double_url",
    "html",
    "double_html",
    "mixed",
    "unicode",
    "utf8",
)


def _encode(value: str, encoding: str) -> str:
    if encoding == "plain":
        return value
    if encoding == "url":
        return quote(value, safe="")
    if encoding == "double_url":
        return quote(quote(value, safe=""), safe="")
    if encoding == "html":
        return _html_escape(value, quote=True)
    if encoding == "double_html":
        return _html_escape(_html_escape(value, quote=True), quote=True)
    if encoding == "mixed":
        return _html_escape(quote(value, safe=""), quote=True)
    if encoding == "unicode":
        return "".join(f"\\u{ord(c):04x}" for c in value)
    if encoding == "utf8":
        return quote(value.encode("utf-8", errors="replace"), safe="")
    return value


# --------------------------------------------------------------------------- #
# Category wrapper templates. Each takes the canary marker and returns a payload.
# All payloads are canary markers — no executable code.
# --------------------------------------------------------------------------- #
def _xss_wrappers(m: str) -> List[str]:
    return [
        f"<wasx>{m}</wasx>",
        f'"><wasx>{m}',
        f"'><wasx>{m}",
        f"<img src=x onerror=wasx{m}>",
        f"<script>wasx{m}</script>",
        f"<svg onload=wasx{m}>",
        f"<body onload=wasx{m}>",
        f"<details open ontoggle=wasx{m}>",
        f"<input onfocus=wasx{m} autofocus>",
        f"<video><source onerror=wasx{m}>",
        f"<a href=\"javascript:wasx{m}\">x</a>",
        f"<style>@import'wasx{m}';</style>",
    ]


def _ssrf_wrappers(m: str) -> List[str]:
    return [
        f"http://127.0.0.1/{m}",
        f"http://localhost/{m}",
        f"http://169.254.169.254/latest/meta-data/{m}",
        f"http://[::1]/{m}",
        f"http://0.0.0.0/{m}",
        f"http://127.0.0.1:80/{m}",
        f"http://169.254.169.254/{m}",
        f"file:///etc/passwd{m}",
        f"http://2130706433/{m}",
        f"http://0x7f000001/{m}",
        f"http://127.1/{m}",
        f"gopher://127.0.0.1/{m}",
    ]


def _path_traversal_wrappers(m: str) -> List[str]:
    return [
        f"../{m}",
        f"../../../{m}",
        f"../../../../{m}",
        f"..%2f{m}",
        f"..%2f..%2f{m}",
        f"..\\{m}",
        f"....//{m}",
        f"..../{m}",
        f"/etc/passwd{m}",
        f"/var/www/{m}",
        f"..%252f{m}",
        f"..%c0%af{m}",
    ]


def _js_execution_wrappers(m: str) -> List[str]:
    return [
        f"wasx;{m}",
        f"eval(\"wasx{m}\")",
        f"setTimeout(\"wasx{m}\",0)",
        f"setInterval(\"wasx{m}\",0)",
        f"Function(\"wasx{m}\")()",
        f"window[\"wasx{m}\"]",
        f"document[\"wasx{m}\"]",
        f"\";wasx{m};//",
        f"'';wasx{m};//",
        f"-->wasx{m}",
        f"javascript:wasx{m}",
        f"data:text/javascript,wasx{m}",
    ]


CATEGORY_WRAPPERS: Dict[str, Callable[[str], List[str]]] = {
    "xss": _xss_wrappers,
    "ssrf": _ssrf_wrappers,
    "path_traversal": _path_traversal_wrappers,
    "js_execution": _js_execution_wrappers,
}

CATEGORIES = tuple(CATEGORY_WRAPPERS.keys())

# Number of unique canary markers. 4 categories x 12 wrappers x 8 encodings
# x 32 markers = 12,288 distinct cases (well over 10,000).
MARKER_COUNT = 32


def _markers() -> List[str]:
    return [f"wasx{i:04d}" for i in range(1, MARKER_COUNT + 1)]


def build_injection_cases(count: int = 0) -> List[Dict[str, str]]:
    """Build the injection payload library.

    ``count`` <= 0 returns the full library (>10,000 cases). A positive count
    truncates to that many cases.
    """
    cases: List[Dict[str, str]] = []
    markers = _markers()
    for category in CATEGORIES:
        wrappers = CATEGORY_WRAPPERS[category](markers[0])  # shape only
        # rebuild per-marker wrapper lists
        for marker in markers:
            wlist = CATEGORY_WRAPPERS[category](marker)
            for wrapper_idx, wrapper in enumerate(wlist):
                for encoding in ENCODINGS:
                    if count and len(cases) >= count:
                        return cases
                    payload = _encode(wrapper, encoding)
                    # wrap index keeps payloads distinct even if a wrapper
                    # template repeats across markers
                    cases.append(
                        {
                            "id": f"INJ-{len(cases) + 1:05d}",
                            "name": (
                                f"{category} / wrapper{wrapper_idx + 1} / "
                                f"{encoding} / {marker}"
                            ),
                            "category": category,
                            "context": category,
                            "encoding": encoding,
                            "wrapper": wrapper_idx + 1,
                            "payload": payload,
                            "marker": marker,
                            "description": (
                                f"Non-executable canary {marker} delivered as a "
                                f"{category} probe (wrapper {wrapper_idx + 1}, "
                                f"{encoding} encoding) to observe reflection and "
                                "response behavior."
                            ),
                        }
                    )
    return cases


# Module-level default library — well over 10,000 distinct cases.
INJECTION_CASES = build_injection_cases()

# Backward-compatible alias (the injection engine historically imported XSS_CASES).
XSS_CASES = INJECTION_CASES


def case_count() -> int:
    return len(INJECTION_CASES)


def category_counts() -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for c in INJECTION_CASES:
        counts[c["category"]] = counts.get(c["category"], 0) + 1
    return counts
