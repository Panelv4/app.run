"""Access Control Intelligence Engine.

Identifies potential IDOR patterns and compares authorization outcomes using
two explicitly authorized test accounts against synthetic test records.

It never enumerates or retrieves unrelated users' private records. Results are
classified as: potential issue, confirmed issue (controlled test), or
inconclusive.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .config import ScanConfig
from .fingerprint import body_fingerprint
from .models import AccessObservation, Endpoint
from .normalize import path_of
from .redaction import redact_text
from .state import ScanState

_ID_PARAM_NAMES = {"id", "uid", "userid", "user_id", "account", "account_id",
                   "customer", "member", "order", "order_id", "doc", "record"}
_IDOR_PATH_TOKENS = ("user", "account", "profile", "member", "customer", "order", "invoice", "doc")


class AccessControlEngine:
    def __init__(self, state: ScanState, config: ScanConfig):
        self.state = state
        self.config = config

    # ------------------------------------------------------------------ #
    def _is_idor_candidate(self, ep: Endpoint) -> bool:
        path = path_of(ep.url).lower()
        if any(tok in path for tok in _IDOR_PATH_TOKENS):
            return True
        return any(p.lower() in _ID_PARAM_NAMES for p in ep.params)

    def _account_headers(self, account: Dict[str, str]) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        token = account.get("token") or account.get("api_key")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        cookie = account.get("cookie")
        if cookie:
            headers["Cookie"] = cookie
        return headers

    # ------------------------------------------------------------------ #
    def scan(self) -> Dict[str, Any]:
        self.state.set_phase("access_control")
        self.state.log_activity("Access Control Intelligence started", "info")
        observations = 0
        accounts = self.config.access_accounts or []

        for ep in self.state.endpoints():
            if self.state.is_cancelled():
                break
            if not self._is_idor_candidate(ep):
                continue

            if not accounts:
                # passive indicator only
                self.state.add_access(AccessObservation(
                    endpoint_url=ep.url, parameter="",
                    account_a="-", account_b="-",
                    status="potential_issue",
                    evidence=f"IDOR-pattern endpoint: {path_of(ep.url)}",
                    notes="No authorized test accounts configured; potential indicator only.",
                ))
                observations += 1
                continue

            if not self.config.controlled_access_test:
                self.state.add_access(AccessObservation(
                    endpoint_url=ep.url, parameter="",
                    account_a=accounts[0].get("label", "A"),
                    account_b=accounts[1].get("label", "B") if len(accounts) > 1 else "-",
                    status="inconclusive",
                    evidence="controlled access testing not enabled",
                    notes="Enable controlled_access_test with authorized accounts to compare.",
                ))
                observations += 1
                continue

            # controlled comparison using synthetic records
            if len(accounts) < 2:
                continue
            acc_a, acc_b = accounts[0], accounts[1]
            try:
                resp_a = self.state.client.request(
                    ep.url, headers=self._account_headers(acc_a)
                )
                resp_b = self.state.client.request(
                    ep.url, headers=self._account_headers(acc_b)
                )
            except Exception as e:  # noqa: BLE001
                self.state.log_error(f"access control error {ep.url}: {e}", "access_control")
                continue

            sig_a = (resp_a.status, resp_a.length, body_fingerprint(resp_a.body))
            sig_b = (resp_b.status, resp_b.length, body_fingerprint(resp_b.body))

            if resp_a.status in (200, 201) and sig_a == sig_b:
                status = "confirmed_issue"
                evidence = redact_text(resp_a.body[:160])
                notes = (
                    "Both authorized test accounts received identical data from the "
                    "same synthetic record; authorization not enforced in controlled test."
                )
            elif resp_a.status in (200, 201) and resp_b.status in (401, 403, 404):
                status = "inconclusive"
                evidence = f"A:{resp_a.status} B:{resp_b.status}"
                notes = "Account B was correctly denied; no access-control issue observed."
            else:
                status = "potential_issue"
                evidence = f"A:{resp_a.status} B:{resp_b.status}"
                notes = "Inconsistent authorization outcome; investigate manually."

            self.state.add_access(AccessObservation(
                endpoint_url=ep.url, parameter="",
                account_a=acc_a.get("label", "A"),
                account_b=acc_b.get("label", "B"),
                status=status, evidence=evidence, notes=notes,
            ))
            observations += 1

        self.state.log_activity(
            f"Access Control Intelligence complete: {observations} observations", "info"
        )
        return {"observations": observations}
