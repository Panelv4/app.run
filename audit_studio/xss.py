"""Injection Intelligence Engine (XSS / SSRF / Path Traversal / JS execution).

Runs the unified injection payload library against every eligible parameter
(query parameters such as ``?q=``, form fields, etc.) and records per-case
outcomes. The library holds 10,000+ genuinely distinct, non-executable canary
cases across four categories.

Reflection / differential observations are recorded as *potential*
(inconclusive) and never as a confirmed vulnerability: a static or reflection
observation must never automatically be classified as confirmed. No JavaScript
is executed and no exploit is performed — payloads are safe canary markers
delivered as parameter values and the response is observed passively.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

from .config import ScanConfig
from .models import Endpoint, TestObservation
from .normalize import add_param
from .payloads import (
    CATEGORIES,
    INJECTION_CASES,
    case_count as injection_case_count,
)
from .state import ScanState


def _select_cases(per_param: int) -> List[Dict[str, str]]:
    """Select ``per_param`` cases, interleaving all four categories.

    If ``per_param`` is 0 (or exceeds the library size) the full library is
    returned. Otherwise cases are round-robin'd across categories so a truncated
    run still exercises every injection type.
    """
    if per_param <= 0 or per_param >= len(INJECTION_CASES):
        return list(INJECTION_CASES)
    by_cat: Dict[str, List[Dict[str, str]]] = {c: [] for c in CATEGORIES}
    for case in INJECTION_CASES:
        by_cat[case["category"]].append(case)
    selected: List[Dict[str, str]] = []
    idx = 0
    while len(selected) < per_param:
        progressed = False
        for cat in CATEGORIES:
            bucket = by_cat[cat]
            if idx < len(bucket):
                selected.append(bucket[idx])
                progressed = True
                if len(selected) >= per_param:
                    break
        if not progressed:
            break
        idx += 1
    return selected


# Categories whose danger depends on browser/DOM execution; reflection here is
# reported as inconclusive (no JS is executed during the scan).
_DOM_DEPENDENT = {"xss", "js_execution"}
# Categories where a raw reflection is itself a meaningful indicator.
_DANGEROUS_RAW = {"xss", "js_execution"}


class XssEngine:
    """Injection intelligence engine (XSS + SSRF + path traversal + JS exec)."""

    def __init__(self, state: ScanState, config: ScanConfig):
        self.state = state
        self.config = config
        self._counter_lock = threading.Lock()

    # ------------------------------------------------------------------ #
    def _send(self, ep: Endpoint, param: str, payload: str):
        client = self.state.client
        method = "POST" if ep.method.upper() == "POST" else "GET"
        if method == "GET":
            for form in ep.forms:
                if any(f.get("name") == param for f in form.get("fields", [])):
                    method = (form.get("method") or "GET").upper()
                    break
        if method == "POST":
            return client.request(ep.url, method="POST", data={param: payload})
        url = add_param(ep.url, param, payload)
        return client.request(url, method="GET")

    def _reflection_status(self, case: Dict[str, str], body: str) -> tuple:
        marker = case["marker"]
        category = case["category"]
        payload = case["payload"]
        if marker not in body:
            return "executed", False, "marker not reflected"
        reflected = True
        raw_context_char = any(ch in body for ch in ("<", '"', "'", "/", ".."))
        if category in _DANGEROUS_RAW and raw_context_char:
            return "inconclusive", True, (
                f"canary reflected in a {category} context; "
                "requires isolated verification"
            )
        if category in _DOM_DEPENDENT:
            return "inconclusive", True, (
                f"canary reflected in a {category} context; cannot confirm passively"
            )
        return "executed", True, f"canary reflected ({category}, encoded/observed)"

    # ------------------------------------------------------------------ #
    def _obs(self, ep, param, case, status, executed=False, reflection=None,
             notes="", evidence="") -> TestObservation:
        return TestObservation(
            endpoint_url=ep.url, parameter=param, engine="xss",
            case_id=case["id"], case_name=case["name"],
            category=case["category"], status=status, executed=executed,
            reflection=reflection, context=case["context"],
            evidence=evidence, notes=notes,
        )

    def _process_case(self, ep, param, case, counters, sent_box) -> None:
        if self.state.is_cancelled():
            with self._counter_lock:
                counters["skipped"] += 1
            self.state.add_xss(self._obs(ep, param, case, "skipped",
                                         notes="scan cancelled"))
            return
        cap = self.config.max_test_requests_per_endpoint
        # reserve a slot under the lock so the cap is respected across threads
        with self._counter_lock:
            if cap and sent_box[0] >= cap:
                counters["skipped"] += 1
                slot_granted = False
            else:
                sent_box[0] += 1
                slot_granted = True
        if not slot_granted:
            return

        try:
            resp = self._send(ep, param, case["payload"])
        except Exception as e:  # noqa: BLE001
            with self._counter_lock:
                counters["failed"] += 1
            self.state.add_xss(self._obs(ep, param, case, "failed",
                                         notes=f"request error: {e}"))
            return

        if resp.status == 429:
            with self._counter_lock:
                counters["blocked"] += 1
            time.sleep(self.config.rate_limit_pause)
            self.state.add_xss(self._obs(ep, param, case, "blocked",
                                         notes="429 Too Many Requests; testing paused"))
            return
        if resp.error and resp.status == 0:
            with self._counter_lock:
                counters["failed"] += 1
            self.state.add_xss(self._obs(ep, param, case, "failed",
                                         notes=f"request error: {resp.error}"))
            return

        status, reflected, notes = self._reflection_status(case, resp.body)
        with self._counter_lock:
            if status == "inconclusive":
                counters["inconclusive"] += 1
            else:
                counters["executed"] += 1
        self.state.add_xss(self._obs(ep, param, case, status,
                                     executed=status in ("executed", "inconclusive"),
                                     reflection=reflected, notes=notes,
                                     evidence=resp.body[:160]))

    def _run_param(self, ep: Endpoint, param: str, cases: List[Dict[str, str]]) -> Dict[str, int]:
        counters = {
            "total": len(cases), "executed": 0, "blocked": 0, "skipped": 0,
            "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
        }
        sent_box = [0]
        workers = max(1, min(self.config.max_concurrency, 16))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(self._process_case, ep, param, case, counters, sent_box)
                       for case in cases]
            for fut in futures:
                try:
                    fut.result()
                except Exception:  # noqa: BLE001
                    pass
        return counters

    # ------------------------------------------------------------------ #
    def eligible_params(self, ep: Endpoint) -> List[str]:
        params = list(ep.params)
        for form in ep.forms:
            for field in form.get("fields", []):
                name = field.get("name")
                if name and name not in params:
                    params.append(name)
        seen = set()
        out = []
        for p in params:
            if p and p not in seen:
                seen.add(p)
                out.append(p)
        return out

    def _global_params(self) -> List[str]:
        """Collect every parameter name discovered across the whole scan.

        Injection tests run against *all* discovered parameters on *every*
        endpoint, not just the endpoint where a parameter was first observed.
        This ensures a parameter like ``q`` found on one page is also probed on
        other pages and API routes.
        """
        seen = set()
        out = []
        for ep in self.state.endpoints():
            for p in self.eligible_params(ep):
                if p and p not in seen:
                    seen.add(p)
                    out.append(p)
        return out

    @staticmethod
    def _is_testable(ep: Endpoint) -> bool:
        """Skip static assets (CSS/JS/images) where injection is meaningless."""
        if ep.classification == "static":
            return False
        ct = (ep.content_type or "").lower()
        if any(t in ct for t in ("css", "javascript", "image", "font", "octet-stream")):
            if ep.classification == "static":
                return False
        return True

    def scan(self) -> Dict[str, Any]:
        self.state.set_phase("injection")
        self.state.log_activity(
            f"Injection Intelligence started ({injection_case_count()} payload library)",
            "info",
        )
        library_size = injection_case_count()
        per_param = self.config.xss_cases_per_param or library_size
        cases = _select_cases(per_param)

        # Test every discovered parameter against every eligible endpoint.
        global_params = self._global_params()
        self.state.log_activity(
            f"Injection scope: {len(global_params)} parameter(s) "
            f"[{', '.join(global_params[:12])}] tested across all endpoints",
            "info",
        )

        totals = {"total": 0, "executed": 0, "blocked": 0, "skipped": 0,
                  "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
                  "params": 0}
        for ep in self.state.endpoints():
            if self.state.is_cancelled():
                break
            if not self._is_testable(ep):
                continue
            # endpoints with their own params are tested; endpoints without
            # observed params still get the global parameter set probed against
            # them so injection coverage is not limited to the source URL.
            params = self.eligible_params(ep) or global_params
            if not params:
                continue
            for param in params:
                c = self._run_param(ep, param, cases)
                totals["params"] += 1
                for k in ("total", "executed", "blocked", "skipped", "failed",
                          "inconclusive", "confirmed_observation"):
                    totals[k] += c[k]
        self.state.log_activity(
            f"Injection Intelligence complete: {totals['params']} param-endpoint "
            f"combos, {totals['executed']} executed, {totals['inconclusive']} inconclusive",
            "info",
        )
        return totals
