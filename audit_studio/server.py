"""Local web server: dashboard UI + REST API.

Binds to localhost by default and protects state-changing endpoints with a
CSRF token plus same-origin checks. All read endpoints return JSON derived from
the live :class:`ScanState`.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs, unquote

from . import __version__, __product__
from .config import ScanConfig
from .models import SEVERITIES
from .reporting import build_csv, build_html_report, build_json_report
from .scanner import ScanRunner

_STATIC_DIR = os.environ.get("WAS_STATIC_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "static"
)
_runner = ScanRunner()
_csrf_tokens: set = set()
_csrf_lock = threading.Lock()


def _new_csrf() -> str:
    tok = secrets.token_urlsafe(24)
    with _csrf_lock:
        _csrf_tokens.add(tok)
    return tok


def _valid_csrf(token: str) -> bool:
    with _csrf_lock:
        return token in _csrf_tokens


# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = f"{__product__}/{__version__}"

    # ---- helpers ------------------------------------------------------ #
    def _send_json(self, payload, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, status: int = 200, ctype: str = "text/plain; charset=utf-8") -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, path: str) -> None:
        # path is relative to static dir
        safe = os.path.normpath(os.path.join(_STATIC_DIR, path))
        if not safe.startswith(_STATIC_DIR) or not os.path.isfile(safe):
            self._send_text("Not found", 404)
            return
        ext = os.path.splitext(safe)[1].lower()
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".svg": "image/svg+xml",
            ".ico": "image/x-icon",
        }.get(ext, "application/octet-stream")
        with open(safe, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # never let browsers cache static assets (avoids stale modal/CSS bugs)
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        self.wfile.write(data)

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin", "")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        return origin.split("://")[-1].split("/")[0] == host

    def _check_post(self) -> bool:
        token = self.headers.get("X-CSRF-Token", "")
        if not _valid_csrf(token) or not self._origin_ok():
            self._send_json({"error": "forbidden: invalid CSRF token or cross-origin"}, 403)
            return False
        return True

    def _read_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def log_message(self, fmt, *args):  # quieter logging, no credentials
        return

    # ---- GET --------------------------------------------------------- #
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", f"was_csrf={_new_csrf()}; Path=/; SameSite=Strict")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with open(os.path.join(_STATIC_DIR, "index.html"), "rb") as fh:
                self.wfile.write(fh.read())
            return

        if path.startswith("/static/"):
            self._send_static(path[len("/static/"):])
            return

        state = _runner.state
        # --- report downloads
        if path == "/api/report/json":
            if state is None:
                self._send_json({"error": "no scan"}, 409)
                return
            self._send_text(json.dumps(build_json_report(state), indent=2),
                            ctype="application/json")
            return
        if path == "/api/report/html":
            if state is None:
                self._send_json({"error": "no scan"}, 409)
                return
            self._send_text(build_html_report(state), ctype="text/html")
            return
        if path.startswith("/api/report/csv/"):
            if state is None:
                self._send_json({"error": "no scan"}, 409)
                return
            kind = path.rsplit("/", 1)[-1]
            self._send_text(build_csv(state, kind),
                            ctype="text/csv; charset=utf-8")
            return

        # --- API reads
        if path == "/api/status":
            if state is None:
                self._send_json({"running": False, "scan": None})
                return
            self._send_json({"running": _runner.is_running(), "scan": state.snapshot()})
            return

        if path == "/api/overview":
            if state is None:
                self._send_json({"summary": None, "severity": {s: 0 for s in SEVERITIES}})
                return
            findings = state.findings()
            sev = {s: 0 for s in SEVERITIES}
            for f in findings:
                sev[f.severity] = sev.get(f.severity, 0) + 1
            self._send_json({"summary": state.summary().to_dict(), "severity": sev,
                             "running": _runner.is_running()})
            return

        if path == "/api/dom_xss":
            self._send_json(dict(state.dom_xss_findings) if state else {})
            return

        if path == "/api/endpoints":
            self._send_json(self._paginate(state.endpoints() if state else [], qs,
                                           lambda e: e.to_dict(),
                                           ["url", "method", "classification", "source"]))
            return

        if path == "/api/findings":
            engine = qs.get("engine", [None])[0]
            items = state.findings(engine) if state else []
            self._send_json(self._paginate(items, qs, lambda f: f.to_dict(),
                                           ["endpoint_url", "category", "severity"]))
            return

        # Live vulnerability notifications: returns only the findings added
        # since index ``since`` (append-only), so the dashboard can show a
        # toast for each new vulnerability without polling the full list.
        if path == "/api/notifications":
            since = 0
            if state is not None:
                try:
                    since = int(qs.get("since", ["0"])[0])
                except (TypeError, ValueError):
                    since = 0
                items = state.findings_since(since)
            else:
                items = []
            self._send_json({"since": since, "new": len(items),
                             "total": len(state.findings()) if state else 0,
                             "items": [f.to_dict() for f in items]})
            return

        if path == "/api/xss":
            items = state.xss() if state else []
            self._send_json(self._paginate(items, qs, lambda o: o.to_dict(),
                                           ["endpoint_url", "parameter", "status", "category"]))
            return

        if path == "/api/sqli":
            items = state.sqli() if state else []
            self._send_json(self._paginate(items, qs, lambda o: o.to_dict(),
                                           ["endpoint_url", "parameter", "status", "category"]))
            return

        if path == "/api/http":
            items = state.http() if state else []
            self._send_json(self._paginate(items, qs, lambda o: o.to_dict(),
                                           ["endpoint_url", "test_name", "status"]))
            return

        if path == "/api/access":
            items = state.access() if state else []
            self._send_json(self._paginate(items, qs, lambda o: o.to_dict(),
                                           ["endpoint_url", "status", "account_a", "account_b"]))
            return

        if path == "/api/headers":
            items = [f for f in (state.findings() if state else []) if f.engine == "security_config"]
            self._send_json(self._paginate(items, qs, lambda f: f.to_dict(),
                                           ["endpoint_url", "category", "severity"]))
            return

        if path == "/api/forms":
            items = state.forms() if state else []
            self._send_json(self._paginate(items, qs, lambda f: f.to_dict(), ["endpoint_url"]))
            return

        if path == "/api/activity":
            data = {"activity": state.activity() if state else [],
                    "errors": state.errors() if state else []}
            self._send_json(data)
            return

        if path == "/api/coverage":
            if state is None:
                self._send_json({"xss": {}, "sqli": {}, "xss_by_category": {}})
                return
            from .reporting import _cov_text
            from collections import Counter
            cats = Counter(o.category for o in state.xss())
            self._send_json({
                "xss": _cov_text(state.xss()),
                "sqli": _cov_text(state.sqli()),
                "xss_by_category": dict(cats),
            })
            return

        self._send_json({"error": "not found"}, 404)

    # ---- POST -------------------------------------------------------- #
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._check_post():
            return
        body = self._read_body()
        if path == "/api/scan/start":
            target = (body.get("target") or "").strip()
            if not target:
                self._send_json({"error": "target required"}, 400)
                return
            if not target.startswith(("http://", "https://")):
                self._send_json({"error": "target must be http(s)"}, 400)
                return
            if _runner.is_running():
                self._send_json({"error": "a scan is already running"}, 409)
                return
            cfg = ScanConfig.from_dict(body.get("config"))
            cfg.target = target
            cfg.extra_origins = body.get("extra_origins", []) or []
            cfg.access_accounts = body.get("access_accounts", []) or []
            if body.get("controlled_access_test"):
                cfg.controlled_access_test = True
            try:
                state = _runner.start(cfg)
            except ValueError as e:
                self._send_json({"error": str(e)}, 409)
                return
            self._send_json({"started": True, "scan_id": state.scan_id})
            return
        if path == "/api/scan/stop":
            _runner.stop()
            self._send_json({"stopping": True})
            return
        if path == "/api/scan/scope":
            origin = (body.get("origin") or "").strip()
            if state := _runner.state:
                from .normalize import origin_of
                if origin_of(origin):
                    state.config.extra_origins.append(origin_of(origin))
                    if state.client:
                        state.client.add_origin(origin)
                    self._send_json({"added": True})
                    return
            self._send_json({"error": "no active scan"}, 409)
            return
        self._send_json({"error": "not found"}, 404)

    # ---- pagination -------------------------------------------------- #
    def _paginate(self, items: List[Any], qs, mapper, search_fields) -> Dict[str, Any]:
        search = (qs.get("search", [""])[0] or "").lower()
        sort = qs.get("sort", ["url"])[0]
        page = max(1, int(qs.get("page", ["1"])[0] or "1"))
        page_size = min(200, max(1, int(qs.get("page_size", ["25"])[0] or "25")))

        filtered = items
        if search:
            filtered = [i for i in filtered if any(
                search in str(getattr(i, f, "")).lower() for f in search_fields
            )]
        # severity filter for findings
        sev = qs.get("severity", [None])[0]
        if sev and hasattr(filtered[0] if filtered else object, "severity"):
            filtered = [i for i in filtered if getattr(i, "severity") == sev]
        status = qs.get("status", [None])[0]
        if status and hasattr(filtered[0] if filtered else object, "status"):
            filtered = [i for i in filtered if getattr(i, "status") == status]
        category = qs.get("category", [None])[0]
        if category and hasattr(filtered[0] if filtered else object, "category"):
            filtered = [i for i in filtered if getattr(i, "category") == category]

        reverse = sort.startswith("-")
        key = sort.lstrip("-")
        filtered.sort(key=lambda i: str(getattr(i, key, "")).lower(), reverse=reverse)

        total = len(filtered)
        start = (page - 1) * page_size
        page_items = filtered[start:start + page_size]
        return {"total": total, "page": page, "page_size": page_size,
                "items": [mapper(i) for i in page_items]}


import socket as _socket


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def _find_free_port(host: str, preferred: int, max_try: int = 50) -> int:
    """Return a free TCP port, starting at *preferred* and scanning upward."""
    for p in range(preferred, preferred + max_try):
        with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as s:
            s.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, p))
                return p
            except OSError:
                continue
    return preferred


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    # If the preferred port is already in use (e.g. a previous run did not
    # release it), automatically scan for the next free port so the
    # standalone always starts instead of crashing with OSError 98.
    actual_port = port
    try:
        server = create_server(host, port)
    except OSError:
        actual_port = _find_free_port(host, port + 1)
        server = create_server(host, actual_port)
    print(f"{__product__} {__version__} running at http://{host}:{actual_port}", flush=True)
    print("Local UI only — bind to 127.0.0.1. Do not expose to untrusted networks.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
