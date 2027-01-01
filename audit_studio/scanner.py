"""Scan orchestrator.

Runs the discovery engine, fetches baseline responses, then executes every
detection engine in order against the shared :class:`ScanState`. Cancellation is
cooperative and checked between engines and within test loops.
"""
from __future__ import annotations

import threading
from typing import Any, Dict, Optional

from .config import ScanConfig
from .crawler import DeepEndpointDiscovery
from .dataleak import DataLeakEngine
from .headers import SecurityConfigEngine
from .httpresp import HttpResponseEngine
from .httpclient import ScopedHttpClient
from .accesscontrol import AccessControlEngine
from .sqli import SqliEngine
from .state import ScanState
from .xss import XssEngine


class ScanRunner:
    """Manages a single scan job on a background thread."""

    def __init__(self):
        self._thread: Optional[threading.Thread] = None
        self.state: Optional[ScanState] = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    def start(self, config: ScanConfig) -> ScanState:
        """Start a scan; raises ValueError if one is already running."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise ValueError("A scan is already running")
            try:
                state = ScanState.acquire(config)
            except ValueError:
                raise
            self.state = state
            self._thread = threading.Thread(
                target=self._run, args=(state,), name="was-scan", daemon=True
            )
            self._thread.start()
            return state

    def stop(self) -> None:
        with self._lock:
            if self.state is not None:
                self.state.cancel()
                self.state.log_activity("Stop requested; scan will halt after current step", "warn")

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ------------------------------------------------------------------ #
    def _fetch_baselines(self, state: ScanState, client: ScopedHttpClient) -> None:
        state.set_phase("response_inspection")
        # Fetch baseline responses for every non-dead, non-static, non-config
        # endpoint — INCLUDING discovered-but-unfetched ones (status=None).
        # Fetching them records their real status, so the injection engines'
        # _is_testable check (which skips status=None) sees an accurate status
        # afterwards. 404/410 dead endpoints and static/config assets are
        # skipped (they produce no findings). Endpoints with parameters are
        # prioritised first — they are the most likely injection targets.
        from .xss import XssEngine
        candidates = [ep for ep in state.endpoints()
                      if ep.method.upper() in ("GET", "POST", "")
                      and ep.status not in (404, 410)
                      and not XssEngine._is_static_or_config(ep)]
        # prioritise endpoints that declare their own parameters, then JSON
        # endpoints (data-leak targets), then the rest
        candidates.sort(key=lambda e: (
            0 if e.params else (1 if "json" in (e.content_type or "").lower() else 2),
            e.discovered_at))
        cap = state.config.max_baseline_fetches
        if cap and len(candidates) > cap:
            candidates = candidates[:cap]
            state.log_activity(
                f"baseline fetch capped at {cap} endpoints "
                f"({len(candidates)} prioritised)", "info")
        state.log_activity(
            f"Fetching baseline responses for {len(candidates)} inspectable "
            f"endpoint(s)", "info")
        for ep in candidates:
            if state.is_cancelled():
                break
            if ep.url in state.responses:
                continue
            try:
                resp = client.request(ep.url)
                state.responses[ep.url] = resp
                # record the real status on the endpoint so injection engines
                # can decide testability accurately
                if resp.status != 0 and ep.status is None:
                    ep.status = resp.status
            except Exception as e:  # noqa: BLE001
                state.log_error(f"baseline fetch error {ep.url}: {e}", "scanner")

    # ------------------------------------------------------------------ #
    def _run(self, state: ScanState) -> None:
        try:
            client = ScopedHttpClient(state.config)
            # discovery
            crawler = DeepEndpointDiscovery(state, state.config)
            crawler.run(client)
            if state.is_cancelled():
                state.finish("cancelled")
                return

            # baseline responses — only fetch for endpoints that can actually be
            # inspected (skip 404/410 dead endpoints, static assets and config
            # files). On large real-world targets with hundreds of endpoints,
            # fetching baselines for dead/static URLs wastes most of the time
            # budget and starves the injection engines.
            self._fetch_baselines(state, client)
            if state.is_cancelled():
                state.finish("cancelled")
                return

            # engines — injection (XSS/SQLi) runs FIRST so the scan reaches
            # the core vulnerability-detection work even on large targets where
            # the time budget is tight. Data-leak, HTTP-response, access-control
            # and security-config follow.
            XssEngine(state, state.config).scan()
            if state.is_cancelled():
                state.finish("cancelled"); return

            SqliEngine(state, state.config).scan()
            if state.is_cancelled():
                state.finish("cancelled"); return

            DataLeakEngine(state).scan(state.responses)
            if state.is_cancelled():
                state.finish("cancelled"); return

            HttpResponseEngine(state, state.config).scan()
            if state.is_cancelled():
                state.finish("cancelled"); return

            AccessControlEngine(state, state.config).scan()
            if state.is_cancelled():
                state.finish("cancelled"); return

            SecurityConfigEngine(state).scan()

            state.finish("completed")
            state.log_activity("Scan completed", "info")
        except Exception as e:  # noqa: BLE001
            state.log_error(f"scan failed: {e}", "scanner")
            state.finish("failed")
        finally:
            state.release()
            # keep the last state available so the API/reports can read results
            # after the scan thread finishes (do not null it out).
