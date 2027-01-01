#!/usr/bin/env python3
"""Web Audit Studio — Advanced Web Security Intelligence Platform.

Launcher entry point. Preserves the original single-command launch workflow:

    python web_audit_studio.py            # launch the local dashboard
    python web_audit_studio.py --cli https://target.example   # headless scan

The application is an in-place upgrade of Web Audit Studio 1.0.0. All original
capabilities (same-origin discovery, sitemap, robots.txt, JS route extraction,
query/form discovery, static XSS source/sink detection, security headers, cookie
attributes, request logging, progress monitoring, stop, JSON/CSV export and the
browser UI) are preserved and extended by six interconnected intelligence
engines.
"""
from __future__ import annotations

import argparse
import json
import sys
import os

from audit_studio import __version__, __product__
from audit_studio.config import ScanConfig
from audit_studio.reporting import build_csv, build_html_report, build_json_report
from audit_studio.scanner import ScanRunner
from audit_studio.server import run_server


def run_cli(target: str, config: ScanConfig, out_dir: str = "reports") -> int:
    """Headless scan: run to completion and write JSON/CSV/HTML reports."""
    os.makedirs(out_dir, exist_ok=True)
    runner = ScanRunner()
    print(f"[{__product__}] starting scan of {target}")
    state = runner.start(config)
    while runner.is_running():
        if state.is_cancelled():
            print("scan cancelled")
            break
        import time

        time.sleep(0.5)
    print(f"[{__product__}] scan finished with status: {state.status}")
    stamp = state.scan_id

    json_path = os.path.join(out_dir, f"was_report_{stamp}.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(build_json_report(state), fh, indent=2)

    with open(os.path.join(out_dir, f"was_report_{stamp}.html"), "w", encoding="utf-8") as fh:
        fh.write(build_html_report(state))

    for kind in ("endpoints", "data_leaks", "xss", "sqli", "http_anomalies", "access"):
        with open(os.path.join(out_dir, f"{kind}_{stamp}.csv"), "w", encoding="utf-8") as fh:
            fh.write(build_csv(state, kind))

    summary = state.summary()
    print(f"  endpoints: {summary.endpoints}  data_leaks: {summary.data_leaks}  "
          f"xss_cases: {summary.xss_cases}  sqli_cases: {summary.sqli_cases}")
    print(f"  reports written to: {os.path.abspath(out_dir)}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=f"{__product__} {__version__}")
    parser.add_argument("--host", default="127.0.0.1", help="UI bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="UI port (default 8765)")
    parser.add_argument("--target", help="headless scan target URL")
    parser.add_argument("--out", default="reports", help="headless report output dir")
    parser.add_argument("--max-pages", type=int, default=150)
    parser.add_argument("--max-depth", type=int, default=4)
    parser.add_argument("--delay", type=float, default=0.15)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--concurrency", type=int, default=6)
    parser.add_argument("--no-notify", action="store_true",
                        help="suppress vulnerability notifications (console + desktop)")
    args = parser.parse_args(argv)

    if args.target:
        config = ScanConfig(
            target=args.target,
            max_pages=args.max_pages,
            max_depth=args.max_depth,
            delay=args.delay,
            timeout=args.timeout,
            max_concurrency=args.concurrency,
            notify_enabled=not args.no_notify,
        )
        return run_cli(args.target, config, args.out)

    print(f"{__product__} {__version__}", flush=True)
    print("Launching local dashboard. Open the printed URL in your browser.", flush=True)
    run_server(args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
