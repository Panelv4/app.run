"""Sitemap and robots.txt parsing.

Uses ``xml.etree.ElementTree`` with a fallback regex scan so malformed sitemap
XML still yields as many URLs as possible.
"""
from __future__ import annotations

import re
from typing import List
from xml.etree import ElementTree as ET

_LOC_TAGS = ("{http://www.sitemaps.org/schemas/sitemap/0.9}loc", "loc")


def parse_sitemap(xml_text: str) -> List[str]:
    """Return the list of URLs found in a sitemap (or sitemap index)."""
    urls: List[str] = []
    try:
        root = ET.fromstring(xml_text or "")
    except ET.ParseError:
        # malformed XML: fall back to a regex scan for <loc>...</loc>
        return _regex_locs(xml_text)

    # sitemap index: <sitemapindex><sitemap><loc>...</loc></sitemap>
    for loc in root.iter():
        tag = loc.tag
        if tag.endswith("}loc") or tag == "loc":
            if loc.text and loc.text.strip():
                urls.append(loc.text.strip())
    return urls


def _regex_locs(text: str) -> List[str]:
    return [m.group(1).strip() for m in re.finditer(r"<loc>\s*(.*?)\s*</loc>", text or "", re.DOTALL | re.IGNORECASE)]


_USER_AGENT_LINE = re.compile(
    r"^\s*(?:User-agent|user-agent)\s*:\s*(.*?)\s*$", re.IGNORECASE
)
_DISALLOW_LINE = re.compile(r"^\s*(Disallow|Allow)\s*:\s*(.*?)\s*$", re.IGNORECASE)


def parse_robots(robots_text: str) -> dict:
    """Parse robots.txt into a per-user-agent allow/disallow map.

    Returns ``{"<user-agent>": {"disallow": [...], "allow": [...]}}`` plus an
    ``"*"`` entry for the catch-all rules.
    """
    rules: dict = {}
    current: str = "*"
    rules.setdefault(current, {"disallow": [], "allow": []})
    for line in (robots_text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _USER_AGENT_LINE.match(line)
        if m:
            current = m.group(1).lower()
            rules.setdefault(current, {"disallow": [], "allow": []})
            continue
        m = _DISALLOW_LINE.match(line)
        if m:
            kind = m.group(1).lower()
            rules[current][kind].append(m.group(2))
    return rules


def robots_allows(robots_rules: dict, path: str, user_agent: str = "*") -> bool:
    """Return True if ``path`` is allowed by the applicable robots rules."""
    applicable = robots_rules.get(user_agent, robots_rules.get("*", {}))
    allow = [a for a in applicable.get("allow", []) if a]
    disallow = [d for d in applicable.get("disallow", []) if d]
    # longest matching allow wins; otherwise any matching disallow blocks
    best_allow = 0
    best_dis = 0
    for a in allow:
        if path.startswith(a) and len(a) > best_allow:
            best_allow = len(a)
    for d in disallow:
        if path.startswith(d) and len(d) > best_dis:
            best_dis = len(d)
    if best_allow and best_dis:
        return best_allow >= best_dis
    if best_allow:
        return True
    if best_dis:
        return False
    return True
