"""XSS security analysis case library.

Generates genuinely distinct, non-executable canary test definitions. Every case
combines a context, an encoding representation and a unique canary token so that
per-parameter coverage accounting is meaningful. Payloads are safe markers used
for reflection/context detection only — no executable JavaScript is produced.
"""
from __future__ import annotations

from html import escape as _html_escape
from typing import Dict, List
from urllib.parse import quote

# Contexts: how the canary is expected to be interpreted by the browser.
CONTEXTS = (
    "html_body",
    "attribute_double",
    "attribute_single",
    "javascript",
    "url",
    "css",
    "form_action",
    "html_comment",
    "src_attribute",
)

REPRESENTATIONS = (
    "plain",
    "url_encoded",
    "html_encoded",
    "double_url_encoded",
    "double_html_encoded",
    "mixed_encoding",
)

_TOKENS = (
    "wasxalpha", "wasxbravo", "wasxcharlie", "wasxdelta", "wasxecho",
    "wasxfoxtrot", "wasxgolf", "wasxhotel", "wasxindia", "wasxjuliet",
)


def _encode(marker: str, representation: str) -> str:
    if representation == "plain":
        return marker
    if representation == "url_encoded":
        return quote(marker)
    if representation == "html_encoded":
        return _html_escape(marker, quote=True)
    if representation == "double_url_encoded":
        return quote(quote(marker))
    if representation == "double_html_encoded":
        return _html_escape(_html_escape(marker, quote=True), quote=True)
    if representation == "mixed_encoding":
        return _html_escape(quote(marker), quote=True)
    return marker


def _context_wrapper(context: str, marker: str) -> str:
    """Return a context-specific canary payload built around the marker."""
    if context == "html_body":
        return f"<wasx>{marker}</wasx>"
    if context == "attribute_double":
        return f'" wasx="{marker}'
    if context == "attribute_single":
        return f"' wasx='{marker}"
    if context == "javascript":
        return f"wasx;var t{marker};wasx"
    if context == "url":
        return f"javascript:{marker}"
    if context == "css":
        return f"wasx:{{{marker}}}"
    if context == "form_action":
        return f"javascript:{marker}"
    if context == "html_comment":
        return f"<!--{marker}-->"
    if context == "src_attribute":
        return f"wasxsrc={marker}"
    return marker


def build_xss_cases(count: int = 100) -> List[Dict[str, str]]:
    """Build ``count`` distinct XSS analysis case definitions."""
    cases: List[Dict[str, str]] = []
    idx = 0
    for context in CONTEXTS:
        for rep in REPRESENTATIONS:
            for token in _TOKENS:
                if idx >= count:
                    return cases
                idx += 1
                marker = token
                payload = _context_wrapper(context, marker)
                encoded_payload = _encode(payload, rep)
                # The marker we search for in the response is the raw token,
                # decoded so encoded representations still match.
                cases.append(
                    {
                        "id": f"XSS-{idx:03d}",
                        "name": (
                            f"{context.replace('_', ' ').title()} / "
                            f"{rep.replace('_', ' ')} — {token}"
                        ),
                        "category": context,
                        "representation": rep,
                        "payload": encoded_payload,
                        "marker": marker,
                        "context": context,
                        "description": (
                            f"Canary {token} delivered in the {context} context "
                            f"using {rep} encoding to observe reflection and "
                            "output-encoding behavior."
                        ),
                    }
                )
    return cases


# Module-level default library (>= 100 distinct cases).
XSS_CASES = build_xss_cases(110)


def case_count() -> int:
    return len(XSS_CASES)
