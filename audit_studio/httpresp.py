"""Adaptive HTTP Response Intelligence Engine.

Records response behavior (status, headers, content type, length, body
fingerprint, redirect destination, timing, error signature) for a baseline and
controlled variations, then performs differential anomaly detection.

A 200 never proves vulnerability; a 403/405 never proves security; a 500 never
proves SQL injection. Differences are evidence for investigation only.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from .config import ScanConfig
from .fingerprint import body_fingerprint, error_signature, response_fingerprint
from .models import Endpoint, HttpObservation
from .normalize import add_param
from .state import ScanState

STATUS_CLASSIFICATION = {
    200: "ok", 201: "created", 204: "no_content",
    301: "redirect_permanent", 302: "redirect_temporary", 307: "redirect_permanent",
    308: "redirect_permanent",
    400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
    405: "method_not_allowed", 409: "conflict", 422: "unprocessable_entity",
    429: "too_many_requests",
    500: "server_error", 502: "bad_gateway", 503: "service_unavailable",
}


def classify_status(status: int) -> str:
    if status in STATUS_CLASSIFICATION:
        return STATUS_CLASSIFICATION[status]
    if 200 <= status < 300:
        return "success"
    if 300 <= status < 400:
        return "redirect"
    if 400 <= status < 500:
        return "client_error"
    if 500 <= status < 600:
        return "server_error"
    return "unknown"


def _headers_fingerprint(headers: Dict[str, str]) -> str:
    keys = sorted(k for k in headers if not k.lower().startswith(("cookie", "set-cookie", "date", "server")))
    return "|".join(f"{k}={headers[k]}" for k in keys)[:200]


class HttpResponseEngine:
    def __init__(self, state: ScanState, config: ScanConfig):
        self.state = state
        self.config = config

    # ------------------------------------------------------------------ #
    def _record(self, ep: Endpoint, test_name: str, resp) -> None:
        obs = HttpObservation(
            endpoint_url=ep.url,
            parameter="",
            test_name=test_name,
            status=resp.status,
            content_type=resp.content_type,
            length=resp.length,
            body_fingerprint=body_fingerprint(resp.body),
            redirect_destination=resp.final_url if resp.final_url != ep.url else "",
            elapsed_ms=resp.elapsed_ms,
            error_signature=error_signature(resp.body),
            notes=resp.error or "",
            headers_fingerprint=_headers_fingerprint(resp.headers),
        )
        self.state.add_http(obs)

    def _baseline(self, ep: Endpoint):
        resp = self.state.responses.get(ep.url)
        if resp is None:
            resp = self.state.client.request(ep.url)
            self.state.responses[ep.url] = resp
        return resp

    # ------------------------------------------------------------------ #
    def scan(self) -> Dict[str, Any]:
        self.state.set_phase("http_response")
        self.state.log_activity("HTTP Response Intelligence started", "info")
        anomalies = 0
        for ep in self.state.endpoints():
            if self.state.is_cancelled():
                break
            if ep.method.upper() not in ("GET", "POST", ""):
                continue
            try:
                base = self._baseline(ep)
            except Exception as e:  # noqa: BLE001
                self.state.log_error(f"http baseline error {ep.url}: {e}", "http_response")
                continue
            if base.status == 429:
                time.sleep(self.config.rate_limit_pause)
            self._record(ep, "baseline", base)

            base_sig = (base.status, base.length, body_fingerprint(base.body),
                        base.content_type)

            # controlled variations
            variations = []
            if ep.method.upper() in ("GET", ""):
                variations.append(("HEAD_method", self.state.client.request(ep.url, method="HEAD")))
                variations.append(("OPTIONS_method", self.state.client.request(ep.url, method="OPTIONS")))
            # benign parameter variation (if endpoint accepts params)
            if ep.params:
                p = ep.params[0]
                url = add_param(ep.url, p, "wasprobe123")
                variations.append(("param_variation", self.state.client.request(url)))

            for name, resp in variations:
                if resp.status == 429:
                    time.sleep(self.config.rate_limit_pause)
                self._record(ep, name, resp)
                sig = (resp.status, resp.length, body_fingerprint(resp.body), resp.content_type)
                if sig != base_sig:
                    anomalies += 1
                    self.state.log_activity(
                        f"HTTP anomaly on {ep.url} [{name}]: "
                        f"status {base.status}->{resp.status}, "
                        f"len {base.length}->{resp.length}", "warn"
                    )

        self.state.log_activity(
            f"HTTP Response Intelligence complete: {anomalies} anomalies recorded", "info"
        )
        return {"anomalies": anomalies, "observations": len(self.state.http())}
