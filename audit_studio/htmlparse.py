"""Robust HTML parsing utilities (stdlib html.parser only).

Handles malformed HTML gracefully and extracts links, forms, inline scripts,
script sources, comments and query parameters.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit
from html.parser import HTMLParser

_WS = re.compile(r"\s+")


class _LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self.script_srcs: List[str] = []
        self.inline_scripts: List[str] = []
        self.inline_events: List[str] = []
        self.base_href: Optional[str] = None
        self._form_stack: List[Dict[str, Any]] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            href = attrs.get("href")
            if href:
                self.links.append(href)
        elif tag == "link":
            href = attrs.get("href")
            if href:
                self.links.append(href)
        elif tag == "form":
            self._form_stack.append(
                {
                    "action": attrs.get("action", ""),
                    "method": (attrs.get("method") or "GET").upper(),
                    "fields": [],
                }
            )
        elif tag == "input" and self._form_stack:
            self._form_stack[-1]["fields"].append(
                {
                    "name": attrs.get("name", ""),
                    "type": attrs.get("type", "text"),
                    "value": attrs.get("value", ""),
                }
            )
        elif tag == "textarea" and self._form_stack:
            self._form_stack[-1]["fields"].append(
                {"name": attrs.get("name", ""), "type": "textarea", "value": ""}
            )
        elif tag == "select" and self._form_stack:
            self._form_stack[-1]["fields"].append(
                {"name": attrs.get("name", ""), "type": "select", "value": ""}
            )
        elif tag == "script":
            src = attrs.get("src")
            if src:
                self.script_srcs.append(src)
        # iframe / object / embed carry URLs that may carry query parameters
        # or lead to additional in-scope endpoints; treat them like links so
        # the crawler extracts their parameters and follows them in scope.
        elif tag in ("iframe", "embed"):
            src = attrs.get("src")
            if src:
                self.links.append(src)
        elif tag == "object":
            data = attrs.get("data")
            if data:
                self.links.append(data)
        elif tag == "base" and attrs.get("href"):
            self.base_href = attrs.get("href")
        # inline event handlers: onclick, onerror, ...
        for k, v in attrs.items():
            if k.startswith("on") and v:
                self.inline_events.append(v)

    def handle_endtag(self, tag):
        if tag == "form" and self._form_stack:
            form = self._form_stack.pop()
            self.forms.append(form)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)


def _regex_extract_links(html: str) -> List[str]:
    """Broad regex link extraction (xsstrike-style).

    Catches every ``href`` / ``src`` / ``data`` / ``action`` attribute on ANY
    tag — not just ``<a>``, ``<link>``, ``<iframe>``, ``<embed>``, ``<object>``
    as the HTMLParser does. Many SPA frameworks and template engines emit
    links in non-standard tag/attribute combinations that the strict parser
    misses. This mirrors xsstrike's ``photon()`` which uses
    ``re.findall(r'<[aA].*href=[\"\\']{0,1}(.*?)[\"\\']', response)``.

    The regex is intentionally permissive: it matches ``href="..."``,
    ``src='...'``, ``data="..."`` etc. on any tag.
    """
    found: List[str] = []
    if not html:
        return found
    # href/src/data/action/poster/formaction on any tag
    pattern = re.compile(
        r"""(?:href|src|data|action|poster|formaction)"""
        r"""\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )
    for m in pattern.finditer(html):
        found.append(m.group(1))
    # Also catch single-quoted and unquoted attribute values (xsstrike style)
    # unquoted: href=/path  src=http://...
    pattern_unquoted = re.compile(
        r"""(?:href|src|data|action|poster|formaction)"""
        r"""\s*=\s*(?![\"'])([^\s>"'<]+)""",
        re.IGNORECASE,
    )
    for m in pattern_unquoted.finditer(html):
        found.append(m.group(1))
    return found


def parse_html(html: str, base: str = "") -> Dict[str, Any]:
    """Parse HTML and return links/forms/scripts/inline JS/events.

    ``base`` is accepted for API symmetry; URL resolution is performed by the
    caller via :func:`audit_studio.normalize.absolute`.

    In addition to the strict HTMLParser extraction, a broad regex pass
    (:func:`_regex_extract_links`, xsstrike-style) catches URL references in
    ``href``/``src``/``data``/``action`` attributes on any tag. The two
    result sets are merged and de-duplicated so the crawler discovers every
    link a page references.
    """
    collector = _LinkCollector()
    try:
        collector.feed(html or "")
        collector.close()
    except Exception:
        # malformed HTML: return whatever was collected so far
        pass

    inline = list(collector.inline_events)
    # capture inline script blocks separately
    for m in re.finditer(
        r"<script\b[^>]*>(.*?)</script>", html or "", re.IGNORECASE | re.DOTALL
    ):
        text = m.group(1).strip()
        if text:
            collector.inline_scripts.append(text)

    # Merge strict parser links with broad regex extraction (xsstrike style)
    all_links = list(collector.links)
    for link in _regex_extract_links(html or ""):
        all_links.append(link)
    # de-dup preserving order
    seen = set()
    deduped_links = []
    for l in all_links:
        if l not in seen:
            seen.add(l)
            deduped_links.append(l)

    return {
        "links": deduped_links,
        "forms": collector.forms,
        "script_srcs": collector.script_srcs,
        "inline_scripts": collector.inline_scripts,
        "inline_events": inline,
        "base_href": collector.base_href,
    }


def query_params_from_url(url: str) -> List[str]:
    parts = urlsplit(url)
    if not parts.query:
        return []
    return [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]


def extract_comments(html: str) -> List[str]:
    return re.findall(r"<!--(.*?)-->", html or "", re.DOTALL)


def extract_meta_refresh(html: str) -> List[str]:
    return re.findall(
        r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+url=["\']?([^"\'>]+)',
        html or "",
        re.IGNORECASE,
    )
