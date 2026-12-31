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
        state.log_activity("Fetching baseline responses for content inspection", "info")
        for ep in state.endpoints():
            if state.is_cancelled():
                break
            if ep.method.upper() not in ("GET", "POST", ""):
                continue
            if ep.url in state.responses:
                continue
            try:
                resp = client.request(ep.url)
                state.responses[ep.url] = resp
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

            # baseline responses
            self._fetch_baselines(state, client)
            if state.is_cancelled():
                state.finish("cancelled")
                return

            # engines
            DataLeakEngine(state).scan(state.responses)
            if state.is_cancelled():
                state.finish("cancelled"); return

            XssEngine(state, state.config).scan()
            if state.is_cancelled():
                state.finish("cancelled"); return

            SqliEngine(state, state.config).scan()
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
