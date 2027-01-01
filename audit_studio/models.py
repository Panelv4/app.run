"""Shared data models for endpoints, findings and observations.

Everything is JSON-serializable via :meth:`to_dict` so the local API and the
reporting layer can consume the same objects.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

# Severity levels used across all findings.
SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_INFO = "informational"

SEVERITIES = (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    SEVERITY_INFO,
)


def _now() -> float:
    return time.time()


@dataclass
class Endpoint:
    """A discovered endpoint with full discovery metadata."""

    url: str
    path: str = ""
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    source: str = "html_link"
    status: Optional[int] = None
    content_type: str = ""
    response_size: int = 0
    discovered_at: float = field(default_factory=_now)
    requires_auth: Optional[bool] = None
    classification: str = "page"
    depth: int = 0
    origin: str = ""
    forms: List[Dict[str, Any]] = field(default_factory=list)
    js_files: List[str] = field(default_factory=list)
    elapsed_ms: Optional[float] = None

    def key(self) -> str:
        """Deduplication key: normalized method + path + query param names."""
        p = sorted(set(self.params))
        return f"{self.method.upper()}|{self.path}|{','.join(p)}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A security finding produced by any detection engine."""

    endpoint_url: str
    category: str
    severity: str
    confidence: str            # High / Medium / Low
    indicator_count: int = 1
    evidence: str = ""
    content_type: str = ""
    engine: str = ""
    discovered_at: float = field(default_factory=_now)
    remediation: str = ""
    status: str = "open"
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TestObservation:
    """A single executed test case result (XSS / SQLi / HTTP / access)."""

    endpoint_url: str
    parameter: str
    engine: str
    case_id: str
    case_name: str
    category: str
    status: str               # executed/blocked/skipped/failed/inconclusive/confirmed_observation
    executed: bool = False
    reflection: Optional[bool] = None
    context: str = ""
    vector: str = "query"     # fuzz vector: query/form/header/json/path/hpp
    evidence: str = ""
    notes: str = ""
    started_at: float = field(default_factory=_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HttpObservation:
    """A recorded HTTP response variation for differential analysis."""

    endpoint_url: str
    parameter: str
    test_name: str
    status: int
    content_type: str
    length: int
    body_fingerprint: str
    redirect_destination: str
    elapsed_ms: float
    error_signature: str
    notes: str = ""
    headers_fingerprint: str = ""
    observed_at: float = field(default_factory=_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AccessObservation:
    """Result of a controlled authorization comparison between two accounts."""

    endpoint_url: str
    parameter: str
    account_a: str
    account_b: str
    status: str               # potential_issue / confirmed_issue / inconclusive
    evidence: str = ""
    notes: str = ""
    observed_at: float = field(default_factory=_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FormRecord:
    """An HTML form discovered on a page."""

    endpoint_url: str
    action: str
    method: str
    fields: List[Dict[str, Any]] = field(default_factory=list)
    has_password: bool = False
    discovered_at: float = field(default_factory=_now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanSummary:
    """Aggregated counters for the overview dashboard and reports."""

    scan_id: str = ""
    target: str = ""
    started_at: float = 0.0
    finished_at: float = 0.0
    status: str = "idle"
    config: Dict[str, Any] = field(default_factory=dict)

    endpoints: int = 0
    pages_visited: int = 0
    js_files: int = 0
    unique_params: int = 0
    data_leaks: int = 0
    xss_cases: int = 0
    sqli_cases: int = 0
    security_findings: int = 0
    total_findings: int = 0
    http_anomalies: int = 0
    access_observations: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
