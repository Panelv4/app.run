#!/usr/bin/env python3
"""Deliberately vulnerable web application for testing the scanner.

A standalone, self-contained vulnerable site exposing known-weak endpoints
across every vulnerability class the scanner targets: reflected XSS (body,
attribute, script contexts), SQL injection, SSRF, path traversal, plus
"safe" endpoints (escaped reflection, JSON reflection) that must NOT be
confirmed — so false-positive behavior is exercised too.

Run it:
    python vuln_web.py [port]

Then point the scanner at it:
    python web_audit_studio.py --target http://127.0.0.1:8088/

All data is synthetic. For authorized local testing only.
"""
from __future__ import annotations

import html
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs, urlencode

# --------------------------------------------------------------------------- #
# SQLi trigger — precise, matches real injection techniques.
# --------------------------------------------------------------------------- #
_SQLI_RE = re.compile(
    r"(?i)(?:'\s*(?:or|and)\s*'|(?:or|and)\s+\d+\s*=\s*\d+"
    r"|union\s+(?:all\s+)?select|sleep\s*\(|benchmark\s*\(|pg_sleep\s*\("
    r"|'\s*--|--\s|#|/\*|;\s*(?:select|drop|insert|update|delete)\s"
    r"|waitfor\s+delay)"
)


def _is_sqli(value: str) -> bool:
    return bool(_SQLI_RE.search(value or ""))


_PAGE = """<!DOCTYPE html><html><body>
<h1>Vuln Web</h1>
<a href="/xss?q=test">xss body</a>
<a href="/xss2?input=test">xss input</a>
<a href="/xss-attr?name=test">xss attr</a>
<a href="/xss-script?id=test">xss script</a>
<a href="/xss-safe?q=test">xss safe</a>
<a href="/sqli?q=test">sqli</a>
<a href="/ssrf?url=http://example.com">ssrf</a>
<a href="/traversal?file=test">traversal</a>
<form action="/xss-post" method="POST"><input name="q"></form>
<form action="/sqli-post" method="POST"><input name="q"></form>
</body></html>"""


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def _send(self, status: int, body: str, ctype: str = "text/html",
              headers=None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        qs = parse_qs(parts.query)

        if path == "/" or path == "/index.html":
            self._send(200, _PAGE)
        # --- reflected XSS: body context (param q) ---
        elif path == "/xss":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>results: {q}</body></html>")
        # --- reflected XSS: body context (param input — non-common name) ---
        elif path == "/xss2":
            inp = qs.get("input", [""])[0]
            self._send(200, f"<html><body>echo: {inp}</body></html>")
        # --- reflected XSS: attribute context ---
        elif path == "/xss-attr":
            name = qs.get("name", [""])[0]
            self._send(200, f'<html><body><div class="{name}">x</div></body></html>')
        # --- reflected XSS: script context ---
        elif path == "/xss-script":
            idv = qs.get("id", [""])[0]
            self._send(200, f'<html><body><script>var x="{idv}";</script></body></html>')
        # --- SAFE: escaped reflection (must NOT confirm) ---
        elif path == "/xss-safe":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>results: {html.escape(q)}</body></html>")
        # --- JSON reflection (must NOT confirm XSS) ---
        elif path == "/xss-json":
            q = qs.get("q", [""])[0]
            self._send(200, json.dumps({"result": q}), ctype="application/json")
        # --- SQLi: query param ---
        elif path == "/sqli":
            q = qs.get("q", [""])[0]
            if _is_sqli(q):
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + q + "'",
                           ctype="text/plain")
            else:
                self._send(200, f"<html><body>search: {q}</body></html>")
        # --- SQLi: reflection in HTML (also XSS-reflective for non-sqli) ---
        elif path == "/sqli-reflect":
            q = qs.get("q", [""])[0]
            if _is_sqli(q):
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + q + "'",
                           ctype="text/plain")
            else:
                self._send(200, f"<html><body>search: {q}</body></html>")
        # --- SSRF: reflects fetched content (review-only, never auto-confirm) ---
        elif path == "/ssrf":
            url = qs.get("url", [""])[0]
            self._send(200, f"<html><body>fetched: {url}</body></html>")
        # --- Path traversal: reflects the file path (review-only) ---
        elif path == "/traversal":
            f = qs.get("file", [""])[0]
            self._send(200, f"<html><body>file: {f}</body></html>")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        parts = urlsplit(self.path)
        if parts.path == "/xss-post":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            q = parse_qs(body).get("q", [""])[0]
            self._send(200, f"<html><body>posted: {q}</body></html>")
        elif parts.path == "/sqli-post":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            q = parse_qs(body).get("q", [""])[0]
            if _is_sqli(q):
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + q + "'",
                           ctype="text/plain")
            else:
                self._send(200, f"<html><body>posted: {q}</body></html>")
        elif parts.path == "/xss-json-post":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            try:
                data = json.loads(raw) if raw else {}
            except Exception:
                data = {}
            q = str(data.get("q", ""))
            self._send(200, json.dumps({"result": q}), ctype="application/json")
        else:
            self._send(404, "Not Found")


def start_vuln_server(port: int = 8088) -> tuple:
    server = ThreadingHTTPServer(("127.0.0.1", port), VulnHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8088
    srv, base = start_vuln_server(port)
    print(f"vuln web running on {base}  (Ctrl-C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
