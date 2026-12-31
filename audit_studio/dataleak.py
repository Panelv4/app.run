"""Data Leak Intelligence Engine.

Inspects the actual response content of discovered endpoints and detects
potentially exposed information. Every finding is associated with its originating
endpoint, deduplicated and redacted before it reaches the dashboard or reports.

Detection categories:
  A. Email exposure       B. Personal information
  C. Authentication info  D. API exposure
  E. Infrastructure exp.  F. User-data exposure
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .models import Finding, Endpoint
from .normalize import path_of
from .redaction import redact_text
from .state import ScanState

# --------------------------------------------------------------------------- #
# Patterns
# --------------------------------------------------------------------------- #
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s.\-]?)?(?:\d{3}[\s.\-]?){2,3}\d{2,4}(?!\d)"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_INTERNAL_HOST_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:internal|local|corp|intranet|lan|priv|home|test|dev|stage)\b",
    re.IGNORECASE,
)
_PATH_RE = re.compile(
    r"(?:^|[\s\"'`(=:])((?:/[A-Za-z0-9_\-.]+){2,}/(?:[A-Za-z0-9_\-.]+)+"
    r"|[A-Za-z]:\\(?:[A-Za-z0-9_\-]+\\)+[A-Za-z0-9_\-]*)",
    re.IGNORECASE,
)
_STACK_RE = re.compile(
    r"(Traceback \(most recent call last\)"
    r"|at [A-Za-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)"
    r"|NullPointerException|Stack trace|in file .+\.(?:py|rb|php|js|java|cs) line \d+)",
    re.IGNORECASE,
)
_DB_ERROR_RE = re.compile(
    r"(SQL(?:STATE)?\s*[A-Z0-9-]+|MySQL|PostgreSQL|ORA-\d{5}|SQLite|Microsoft SQL Server"
    r"|Syntax error in SQL|unterminated quoted string|mysql_fetch|pg_query"
    r"|DB2|SQLServerException|SQLSTATE)",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret|token|access[_-]?token|auth[_-]?token"
    r"|client[_-]?secret|private[_-]?key|session[_-]?id|bearer)\b[\s\"'\'':=]{1,4}"
    r"([A-Za-z0-9_\-/+=]{8,})"
)
_JWT_RE = re.compile(r"\bey[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_DB_ID_RE = re.compile(r"\b(?:user|user_id|uid|account|customer|member)[_id]?\s*[:=]\s*\d{1,12}\b", re.IGNORECASE)
_DEBUG_RE = re.compile(
    r"(?i)(\"?(?:debug|dev_mode|developer_mode|verbose|environment|app_env)\"?\s*[:=]\s*\"?(?:true|1|on|production|staging|development)\"?)"
)
_GRAPHQL_RE = re.compile(r"(?i)(graphql|/graphql|__schema|__type|introspection)")

_MAIL_DOMAINS = {
    "gmail.com": "Gmail",
    "outlook.com": "Outlook",
    "hotmail.com": "Outlook",
    "live.com": "Outlook",
    "yahoo.com": "Yahoo",
    "ymail.com": "Yahoo",
}

# Severity / confidence / remediation per category.
_CATEGORY_META: Dict[str, Dict[str, str]] = {
    "Email Exposure": {
        "severity": "medium", "confidence": "Medium",
        "remediation": "Remove email addresses from public responses or move them behind access-controlled endpoints; avoid exposing them in APIs and static exports.",
    },
    "Personal Information": {
        "severity": "high", "confidence": "Medium",
        "remediation": "Minimize collection of personal data, mask or pseudonymize identifiers, and ensure responses only return data the caller is authorized to see.",
    },
    "Authentication Information": {
        "severity": "critical", "confidence": "High",
        "remediation": "Immediately rotate any exposed credentials/tokens, remove them from responses, and purge from logs. Enforce secret management and least privilege.",
    },
    "API Exposure": {
        "severity": "high", "confidence": "Medium",
        "remediation": "Restrict debug/internal APIs to authorized environments, disable verbose error output, and validate that API responses do not leak configuration.",
    },
    "Infrastructure Exposure": {
        "severity": "medium", "confidence": "Medium",
        "remediation": "Suppress stack traces and internal host/IP references in client responses; return generic error messages and monitor for information disclosure.",
    },
    "User-Data Exposure": {
        "severity": "critical", "confidence": "High",
        "remediation": "Enforce server-side authorization on data endpoints, add ownership checks, and ensure one account cannot read another account's records.",
    },
}


def _is_public_email_domain(domain: str) -> bool:
    return domain.lower() in _MAIL_DOMAINS


def _count_user_records(body: str) -> int:
    """Estimate the number of user-like records in a JSON body (recursively)."""
    if not body or not body.strip().startswith(("[", "{")):
        return 0
    try:
        import json

        data = json.loads(body)
    except (ValueError, TypeError):
        return 0

    user_keys = {"email", "username", "user", "userid", "user_id", "name", "phone", "mobile"}

    def walk(node):
        count = 0
        if isinstance(node, dict):
            if any(k.lower() in user_keys for k in node.keys()):
                count += 1
            for v in node.values():
                count += walk(v)
        elif isinstance(node, list):
            for item in node:
                count += walk(item)
        return count

    return walk(data)


class DataLeakEngine:
    """Inspects response content and records data-leak findings."""

    def __init__(self, state: ScanState):
        self.state = state

    # ------------------------------------------------------------------ #
    def scan_endpoint(self, ep: Endpoint, body: str, content_type: str) -> None:
        if not body:
            return
        ct = (content_type or "").lower()
        if ct and not any(
            t in ct for t in ("text", "json", "xml", "javascript", "html", "")
        ):
            return

        findings: List[Finding] = []
        seen_indicators: Dict[str, int] = {}

        def add(category: str, indicator: str, confidence: str = "",
                severity: str = "", snippet: str = "") -> None:
            key = (ep.url, category, indicator.lower())
            if self.state.data_leak_seen(key):
                return
            seen_indicators[category] = seen_indicators.get(category, 0) + 1
            meta = _CATEGORY_META[category]
            findings.append(
                Finding(
                    endpoint_url=ep.url,
                    category=category,
                    severity=severity or meta["severity"],
                    confidence=confidence or meta["confidence"],
                    indicator_count=seen_indicators[category],
                    evidence=redact_text(snippet or indicator),
                    content_type=content_type or ct,
                    engine="data_leak",
                    remediation=meta["remediation"],
                    details={"indicator": indicator, "path": path_of(ep.url)},
                )
            )

        # A. Email exposure
        for m in _EMAIL_RE.finditer(body):
            email = m.group(0)
            domain = email.split("@", 1)[1].lower()
            cat = "Email Exposure"
            conf = "High" if _is_public_email_domain(domain) else "Medium"
            # corporate emails on non-public domains are still sensitive
            add(cat, email, confidence=conf, snippet=email)

        # B. Personal information
        for m in _PHONE_RE.finditer(body):
            add("Personal Information", m.group(0), confidence="Medium",
                snippet=m.group(0))

        # C. Authentication-related information
        for m in _TOKEN_RE.finditer(body):
            add("Authentication Information", m.group(1), confidence="High",
                snippet=m.group(0))
        for m in _JWT_RE.finditer(body):
            add("Authentication Information", m.group(0), confidence="High",
                snippet=m.group(0))
        for m in _AWS_KEY_RE.finditer(body):
            add("Authentication Information", m.group(0), confidence="High",
                snippet=m.group(0))

        # D. API exposure
        for m in _DEBUG_RE.finditer(body):
            add("API Exposure", m.group(0), confidence="Medium", snippet=m.group(0))
        for m in _GRAPHQL_RE.finditer(body):
            add("API Exposure", m.group(0), confidence="Low",
                severity="informational", snippet=m.group(0))

        # E. Infrastructure exposure
        for m in _IPV4_RE.finditer(body):
            octets = m.group(0).split(".")
            if len(octets) == 4 and (octets[0] in ("10", "127") or
                                     octets[0] == "192" and octets[1] == "168" or
                                     octets[0] == "172" and 16 <= int(octets[1]) <= 31):
                add("Infrastructure Exposure", m.group(0), confidence="Medium",
                    snippet=m.group(0))
        for m in _INTERNAL_HOST_RE.finditer(body):
            add("Infrastructure Exposure", m.group(0), confidence="Medium",
                snippet=m.group(0))
        for m in _PATH_RE.finditer(body):
            add("Infrastructure Exposure", m.group(1), confidence="Low",
                severity="low", snippet=m.group(0))
        for m in _STACK_RE.finditer(body):
            add("Infrastructure Exposure", m.group(0), confidence="High",
                snippet=m.group(0))
        for m in _DB_ERROR_RE.finditer(body):
            add("Infrastructure Exposure", m.group(0), confidence="High",
                snippet=m.group(0))

        # F. User-data exposure
        n_records = _count_user_records(body)
        if n_records >= 2:
            add("User-Data Exposure", f"{n_records} user records",
                confidence="High", snippet=f"{n_records} user records exposed")
        for m in _DB_ID_RE.finditer(body):
            add("User-Data Exposure", m.group(0), confidence="Medium",
                snippet=m.group(0))

        for f in findings:
            self.state.add_finding(f)
        if findings:
            self.state.log_activity(
                f"Data leak: {len(findings)} finding(s) on {path_of(ep.url)}", "warn"
            )

    # ------------------------------------------------------------------ #
    def scan(self, responses: Dict[str, Any]) -> int:
        self.state.set_phase("data_leak")
        self.state.log_activity("Data Leak Intelligence started", "info")
        count = 0
        for ep in self.state.endpoints():
            if self.state.is_cancelled():
                break
            if ep.method.upper() not in ("GET", "POST", ""):
                continue
            resp = responses.get(ep.url)
            if resp is None or resp.error or resp.status not in (200, 201, 202, 203, 0):
                continue
            try:
                self.scan_endpoint(ep, resp.body, resp.content_type)
                count += 1
            except Exception as e:  # noqa: BLE001
                self.state.log_error(f"data-leak error {ep.url}: {e}", "data_leak")
        self.state.log_activity(f"Data Leak Intelligence complete: {count} endpoints inspected", "info")
        return count
