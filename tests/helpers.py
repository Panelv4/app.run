"""Shared test helpers: synthetic app lifecycle and scan execution."""
from __future__ import annotations

import time
from typing import Tuple

from audit_studio.config import ScanConfig
from audit_studio.scanner import ScanRunner
from tests.synthetic_app import start_synthetic_server


def make_config(base_url: str, **overrides) -> ScanConfig:
    cfg = ScanConfig(
        target=base_url + "/",
        delay=0.0,
        timeout=5.0,
        retries=0,
        max_concurrency=4,
        max_pages=40,
        max_depth=3,
        max_js_files=10,
        max_endpoints=120,
        xss_cases_per_param=150,
        sqli_cases_per_param=150,
        rate_limit_pause=0.0,
        access_accounts=[{"label": "A", "token": "A"}, {"label": "B", "token": "B"}],
        controlled_access_test=True,
    )
    for k, v in overrides.items():
        setattr(cfg, k, v)
    return cfg


def run_scan(base_url: str, **overrides):
    """Run a full scan against ``base_url`` and return the finished state."""
    cfg = make_config(base_url, **overrides)
    runner = ScanRunner()
    state = runner.start(cfg)
    while runner.is_running():
        if state.is_cancelled():
            break
        time.sleep(0.05)
    return state


def start_server_pair() -> Tuple[object, str]:
    return start_synthetic_server()
