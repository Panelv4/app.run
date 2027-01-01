"""Centralized, thread-safe scan state shared by all engines.

A single :class:`ScanState` holds the endpoint inventory, the findings database,
observation logs and progress counters. All mutation is guarded by a re-entrant
lock so concurrent engine threads never corrupt shared structures.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Dict, List, Optional

from .config import ScanConfig
from .models import (
    Endpoint,
    Finding,
    TestObservation,
    HttpObservation,
    AccessObservation,
    FormRecord,
    ScanSummary,
)


class ScanState:
    """Thread-safe container for everything produced during a scan."""

    def __init__(self, scan_id: str, config: ScanConfig):
        self.scan_id = scan_id
        self.config = config
        self.created_at = time.time()
        # runtime HTTP client injected by the orchestrator
        self.client = None
        self.robots_rules: dict = {}
        # cache of baseline responses shared across engines (url -> Response)
        self.responses: dict = {}

        self._lock = threading.RLock()
        self._endpoints: Dict[str, Endpoint] = {}
        self._endpoint_order: List[str] = []
        self._findings: List[Finding] = []
        self._xss: List[TestObservation] = []
        self._sqli: List[TestObservation] = []
        self._http: List[HttpObservation] = []
        self._access: List[AccessObservation] = []
        self._headers: List[Dict[str, Any]] = []
        self._cookies: List[Dict[str, Any]] = []
        self._forms: List[FormRecord] = []
        self._activity: List[Dict[str, Any]] = []
        self._errors: List[Dict[str, Any]] = []
        self._data_leak_keys: set = set()
        # Global registry of every parameter name discovered anywhere during
        # the crawl (links, forms, JS, meta, route templates, ...). Custom
        # parameter names are collected here so injection engines test them
        # across all endpoints rather than relying on a fixed name list.
        self._discovered_params: set = set()

        # DOM XSS source→sink analysis results (path -> list of finding dicts).
        # Populated by the crawler's analyze_dom_xss pass and surfaced in
        # reports for manual review.
        self.dom_xss_findings: Dict[str, List[Dict[str, Any]]] = {}

        self.cancelled = False
        self.status = "running"
        self.started_at = self.created_at
        self.finished_at: Optional[float] = None
        self.progress = 0.0
        self.phase = "initializing"

        # duplicate-job guard: only one active scan per process
        self._active_lock = threading.Lock()
        self.active_jobs: Dict[str, ScanState] = {}

    # ------------------------------------------------------------------ #
    # Job management
    # ------------------------------------------------------------------ #
    @classmethod
    def acquire(cls, config: ScanConfig) -> "ScanState":
        """Create a state and register it as the single active job.

        Raises :class:`ValueError` if a scan is already running, preventing
        duplicate jobs.
        """
        import uuid

        sid = uuid.uuid4().hex[:12]
        state = cls(sid, config)
        with state._active_lock:
            if state.active_jobs:
                raise ValueError("A scan is already running")
            state.active_jobs[sid] = state
        return state

    def release(self) -> None:
        with self._active_lock:
            if self.scan_id in self.active_jobs:
                del self.active_jobs[self.scan_id]

    # ------------------------------------------------------------------ #
    # Cancellation / progress
    # ------------------------------------------------------------------ #
    def cancel(self) -> None:
        with self._lock:
            self.cancelled = True
            self.phase = "cancelling"

    def is_cancelled(self) -> bool:
        with self._lock:
            return self.cancelled

    def set_phase(self, phase: str) -> None:
        with self._lock:
            self.phase = phase

    def set_progress(self, progress: float) -> None:
        with self._lock:
            self.progress = max(0.0, min(1.0, progress))

    def finish(self, status: str = "completed") -> None:
        with self._lock:
            self.status = status
            self.finished_at = time.time()
            self.progress = 1.0

    # ------------------------------------------------------------------ #
    # Endpoint inventory
    # ------------------------------------------------------------------ #
    def add_endpoint(self, ep: Endpoint) -> bool:
        """Add an endpoint; return False if it is a duplicate."""
        with self._lock:
            key = ep.key()
            if key in self._endpoints:
                # merge any new metadata without duplicating the row
                existing = self._endpoints[key]
                if ep.status is not None and existing.status is None:
                    existing.status = ep.status
                for p in ep.params:
                    if p not in existing.params:
                        existing.params.append(p)
                return False
            self._endpoints[key] = ep
            self._endpoint_order.append(key)
            return True

    def get_endpoint(self, key: str) -> Optional[Endpoint]:
        with self._lock:
            return self._endpoints.get(key)

    def endpoints(self) -> List[Endpoint]:
        with self._lock:
            return [self._endpoints[k] for k in self._endpoint_order]

    # ------------------------------------------------------------------ #
    # Findings
    # ------------------------------------------------------------------ #
    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self._findings.append(finding)
        # Emit a notification (what / where / payload) for every confirmed
        # vulnerability. Centralised here so every engine benefits, and
        # guarded by the scan config so it can be disabled if desired.
        if getattr(self.config, "notify_enabled", True):
            try:
                from .notify import notify_finding

                notify_finding(finding)
            except Exception:  # noqa: BLE001 — notification must never break a scan
                pass

    def findings(self, engine: Optional[str] = None) -> List[Finding]:
        with self._lock:
            if engine:
                return [f for f in self._findings if f.engine == engine]
            return list(self._findings)

    def findings_since(self, index: int) -> List[Finding]:
        """Return findings added at index ``index`` or later.

        Findings are append-only and never removed, so the nth finding added
        is always at position ``n``. This lets the dashboard fetch only the
        *new* findings since its last poll for live notifications.
        """
        with self._lock:
            idx = max(0, int(index))
            return list(self._findings[idx:])

    # ------------------------------------------------------------------ #
    # Discovered parameter registry
    # ------------------------------------------------------------------ #
    def add_discovered_param(self, name: str) -> None:
        """Record a parameter name discovered during crawling."""
        name = (name or "").strip()
        if not name:
            return
        with self._lock:
            self._discovered_params.add(name)

    def discovered_params(self) -> List[str]:
        """Every parameter name discovered anywhere during the crawl."""
        with self._lock:
            return sorted(self._discovered_params)

    # ------------------------------------------------------------------ #
    # Data-leak dedup
    # ------------------------------------------------------------------ #
    def data_leak_seen(self, key: str) -> bool:
        with self._lock:
            if key in self._data_leak_keys:
                return True
            self._data_leak_keys.add(key)
            return False

    # ------------------------------------------------------------------ #
    # Observations
    # ------------------------------------------------------------------ #
    def add_xss(self, obs: TestObservation) -> None:
        with self._lock:
            self._xss.append(obs)

    def xss(self) -> List[TestObservation]:
        with self._lock:
            return list(self._xss)

    def add_sqli(self, obs: TestObservation) -> None:
        with self._lock:
            self._sqli.append(obs)

    def sqli(self) -> List[TestObservation]:
        with self._lock:
            return list(self._sqli)

    def add_http(self, obs: HttpObservation) -> None:
        with self._lock:
            self._http.append(obs)

    def http(self) -> List[HttpObservation]:
        with self._lock:
            return list(self._http)

    def add_access(self, obs: AccessObservation) -> None:
        with self._lock:
            self._access.append(obs)

    def access(self) -> List[AccessObservation]:
        with self._lock:
            return list(self._access)

    def add_headers(self, items: List[Dict[str, Any]]) -> None:
        with self._lock:
            self._headers.extend(items)

    def headers(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._headers)

    def add_cookies(self, items: List[Dict[str, Any]]) -> None:
        with self._lock:
            self._cookies.extend(items)

    def cookies(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._cookies)

    def add_form(self, form: FormRecord) -> None:
        with self._lock:
            self._forms.append(form)

    def forms(self) -> List[FormRecord]:
        with self._lock:
            return list(self._forms)

    # ------------------------------------------------------------------ #
    # Activity / errors
    # ------------------------------------------------------------------ #
    def log_activity(self, message: str, level: str = "info") -> None:
        with self._lock:
            self._activity.append(
                {"t": time.time(), "level": level, "message": message}
            )

    def activity(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._activity)

    def log_error(self, message: str, context: str = "") -> None:
        with self._lock:
            self._errors.append({"t": time.time(), "message": message, "context": context})

    def errors(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._errors)

    # ------------------------------------------------------------------ #
    # Snapshot / summary
    # ------------------------------------------------------------------ #
    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scan_id": self.scan_id,
                "target": self.config.target,
                "status": self.status,
                "phase": self.phase,
                "cancelled": self.cancelled,
                "progress": self.progress,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "config": self.config.to_dict(),
                "counts": self.summary().to_dict(),
                "activity": list(self._activity),
                "errors": list(self._errors),
                "dom_xss": dict(self.dom_xss_findings),
            }

    def summary(self) -> ScanSummary:
        with self._lock:
            endpoints = [self._endpoints[k] for k in self._endpoint_order]
            all_params = set(self._discovered_params)
            for ep in endpoints:
                all_params.update(ep.params)
            for f in self._forms:
                for field in f.fields:
                    all_params.add(field.get("name", ""))
            data_leaks = sum(1 for f in self._findings if f.engine == "data_leak")
            security_findings = sum(
                1 for f in self._findings if f.engine == "security_config")
            return ScanSummary(
                scan_id=self.scan_id,
                target=self.config.target,
                started_at=self.started_at,
                finished_at=self.finished_at or 0.0,
                status=self.status,
                config=self.config.to_dict(),
                endpoints=len(endpoints),
                pages_visited=len({e.path for e in endpoints if e.path}),
                js_files=len({u for e in endpoints for u in e.js_files}),
                unique_params=len(all_params),
                data_leaks=data_leaks,
                xss_cases=len(self._xss),
                sqli_cases=len(self._sqli),
                security_findings=security_findings,
                total_findings=len(self._findings),
                http_anomalies=len(self._http),
                access_observations=len(self._access),
            )
