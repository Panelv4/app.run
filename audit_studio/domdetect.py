"""DOM XSS source/sink detection (xsstrike-inspired).

Scans inline JavaScript for *sources* (locations where untrusted data enters
the page) and *sinks* (locations where that data reaches an executable
context). When a source and a sink are found in the same script and a
controlled variable flows between them, the page is flagged as a potential
DOM XSS vector for manual review. JavaScript is never executed — this is
static analysis of the script text only.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

# Sources: places where untrusted data enters the page
_SOURCES = re.compile(
    r"\b(?:document\.(?:URL|documentURI|URLUnencoded|baseURI|cookie|referrer)"
    r"|location\.(?:href|search|hash|pathname|reload|assign|replace)"
    r"|window\.name"
    r"|history\.(?:pushState|replaceState)"
    r"|(?:local|session)Storage)"
    r"\b",
    re.IGNORECASE,
)

# Sinks: places where data reaches an executable / HTML-rendering context.
# Note: patterns starting with "." (e.g. .innerHTML) cannot use a \b before
# the dot because "." is a non-word character — the boundary check would fail
# when the dot is preceded by another non-word char like "'". We anchor each
# alternative individually instead of using a single leading \b.
_SINKS = re.compile(
    r"(?:eval|evaluate|execCommand|assign|navigate|getResponseHeader|open"
    r"|showModalDialog|Function|set(?:Timeout|Interval|Immediate)"
    r"|execScript"
    r"|ScriptElement\.(?:src|text|textContent|innerText)"
    r"|\.innerHTML"
    r"|Range\.createContextualFragment"
    r"|document\.(?:write|writeln)"
    r"|(?:document|window)\.location)",
    re.IGNORECASE,
)


def extract_scripts(html: str) -> List[str]:
    """Return the text content of every inline <script> block in *html*."""
    scripts: List[str] = []
    for m in re.finditer(
        r"<script\b[^>]*>(.*?)</script>", html or "", re.IGNORECASE | re.DOTALL
    ):
        text = m.group(1).strip()
        if text:
            scripts.append(text)
    return scripts


def analyze_dom_xss(html: str) -> List[Dict]:
    """Analyse inline scripts for DOM XSS source→sink flows.

    Returns a list of dicts, one per script that contains at least one
    source and one sink, with details about the lines and variables involved.
    """
    scripts = extract_scripts(html)
    findings: List[Dict] = []
    for idx, script in enumerate(scripts):
        lines = script.split("\n")
        source_lines: List[int] = []
        sink_lines: List[int] = []
        # Track variables assigned from sources (var x = location.hash etc.)
        controlled_vars: List[str] = []

        for lineno, line in enumerate(lines, 1):
            if _SOURCES.search(line):
                source_lines.append(lineno)
                # Try to find the variable that captures the source
                m = re.search(
                    r"\b(?:var|let|const)?\s*([a-zA-Z_$][\w$]*)\s*=\s*[^;]*"
                    r"(?:location|document|window|history|Storage)",
                    line,
                )
                if m:
                    controlled_vars.append(m.group(1))
            if _SINKS.search(line):
                sink_lines.append(lineno)

        if source_lines and sink_lines:
            has_flow = False
            for cv in controlled_vars:
                for sink_line in sink_lines:
                    if cv in lines[sink_line - 1]:
                        has_flow = True
                        break
                if has_flow:
                    break
            finding: Dict = {
                "script_index": idx,
                "source_lines": source_lines,
                "sink_lines": sink_lines,
                "controlled_variables": sorted(set(controlled_vars)),
                "has_flow": has_flow,
            }
            findings.append(finding)
    return findings
