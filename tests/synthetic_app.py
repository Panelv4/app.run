"""Synthetic vulnerable web application for testing detection logic.

A self-contained, deterministic local server that exposes known-weak endpoints so
the engines can be validated without targeting real systems or production data.
All data is synthetic.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

ACCOUNT_A = "A"
ACCOUNT_B = "B"

_PAGE = """<!DOCTYPE html><html><body>
<a href="/page2">page2</a>
<a href="/api/data">data</a>
<a href="/header">header</a>
<a href="/echo/test">echo</a>
<form action="/search" method="GET"><input name="q"></form>
<form action="/submit" method="POST"><input name="msg"><input type="password" name="pw"></form>
<script src="/static/app.js"></script>
</body></html>"""

_JS = """
fetch("/api/data");
fetch("/api/user/1");
var route = "/api/graphql";
window.location.href = "/api/config";
"""

_USERS = [
    {"user_id": 1, "email": "alice@example.com", "name": "Alice"},
    {"user_id": 2, "email": "bob@example.com", "name": "Bob"},
]

# Precise SQLi trigger: matches real injection techniques (boolean, union,
# time-based, stacked, comment) but NOT XSS payloads. A loose "'" or "OR"
# substring test would misfire on XSS payloads such as alert('xss0001') or
# onerror (which contains "or"), so we match whole-word SQLi constructs.
_SQLI_RE = re.compile(
    r"(?i)(?:'\s*(?:or|and)\s*'|(?:or|and)\s+\d+\s*=\s*\d+"
    r"|union\s+(?:all\s+)?select|sleep\s*\(|benchmark\s*\(|pg_sleep\s*\("
    r"|'\s*--|--\s|#|/\*|;\s*(?:select|drop|insert|update|delete)\s"
    r"|waitfor\s+delay)"
)


def _is_sqli(value: str) -> bool:
    return bool(_SQLI_RE.search(value or ""))


class SyntheticHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def _send(self, status: int, body: str, ctype: str = "text/html",
              headers=None, cookie: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        qs = parse_qs(parts.query)

        if path == "/":
            self._send(200, _PAGE, cookie="session=abc123; Path=/")
        elif path == "/page2":
            self._send(200, "<html><body>contact: admin@corp.example phone 555-123-4567</body></html>")
        elif path == "/search":
            q = qs.get("q", [""])[0]
            if _is_sqli(q):
                # simulate a database error for SQLi probes
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + q + "'",
                           ctype="text/plain")
            else:
                # reflects the input unencoded -> XSS reflection
                self._send(200, f"<html><body>results for {q}</body></html>")
        elif path == "/comment":
            cid = qs.get("id", [""])[0]
            self._send(200, f"<html><body>comment {cid}</body></html>")
        elif path == "/api/data":
            body = json.dumps({
                "contact": "admin@example.com",
                "api_key": "AKIAIOSFODNN7EXAMPLE",
                "internal_ip": "10.0.0.5",
                "users": _USERS,
            })
            self._send(200, body, ctype="application/json")
        elif path == "/api/user/1":
            auth = self.headers.get("Authorization", "")
            if not auth:
                self._send(401, json.dumps({"error": "unauthorized"}), ctype="application/json")
            elif auth in (f"Bearer {ACCOUNT_A}", f"Bearer {ACCOUNT_B}"):
                # IDOR: both accounts receive the same synthetic record
                self._send(200, json.dumps(_USERS[0]), ctype="application/json")
            else:
                self._send(403, json.dumps({"error": "forbidden"}), ctype="application/json")
        elif path == "/secret":
            body = json.dumps({"token": "secretvalue123456", "jwt": "eyabcd.efgh.ijkl"})
            self._send(200, body, ctype="application/json")
        elif path == "/error":
            self._send(500, "Traceback (most recent call last): NullPointerException in file app.py line 42")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n", ctype="text/plain")
        elif path == "/admin":
            self._send(403, "Forbidden")
        elif path == "/sitemap.xml":
            host = self.headers.get("Host", self.server.server_address[0])
            base = f"http://{host}"
            xml = (f"<?xml version='1.0'?><urlset><url><loc>{base}/page2</loc></url>"
                   f"<url><loc>{base}/api/data</loc></url></urlset>")
            self._send(200, xml, ctype="application/xml")
        elif path == "/static/app.js":
            self._send(200, _JS, ctype="application/javascript")
        elif path == "/config.json":
            body = json.dumps({"debug": True, "internal_host": "db.internal.corp", "env": "production"})
            self._send(200, body, ctype="application/json")
        elif path == "/method":
            self._send(200, "ok")
        elif path == "/ratelimited":
            if qs.get("rate", ["0"])[0] == "1":
                self._send(429, "Too Many Requests")
            else:
                self._send(200, "ok")
        elif path == "/notfound":
            self._send(404, "Not Found")
        elif path == "/header":
            ua = self.headers.get("User-Agent", "")
            if _is_sqli(ua):
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + ua + "'",
                           ctype="text/plain")
            else:
                self._send(200, f"<html><body>ua: {ua}</body></html>")
        elif path.startswith("/echo/"):
            seg = path[len("/echo/"):]
            if _is_sqli(seg):
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + seg + "'",
                           ctype="text/plain")
            else:
                self._send(200, f"<html><body>seg: {seg}</body></html>")
        elif path == "/api/echo":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            self._send(200, json.dumps({"echo": raw}), ctype="application/json")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        parts = urlsplit(self.path)
        if parts.path == "/submit":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            self._send(200, f"<html><body>submitted {body}</body></html>")
        elif parts.path == "/search":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            q = parse_qs(body).get("q", [""])[0]
            if _is_sqli(q):
                self._send(500, "SQLSTATE 42000: Syntax error in SQL statement near '" + q + "'",
                           ctype="text/plain")
            else:
                self._send(200, f"<html><body>results for {q}</body></html>")
        elif parts.path == "/method":
            self._send(405, "Method Not Allowed")
        else:
            self._send(404, "Not Found")


def start_synthetic_server() -> tuple:
    """Start a synthetic server on an ephemeral port.

    Returns ``(server, base_url)``. The server runs in a background thread.
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0), SyntheticHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"


if __name__ == "__main__":
    srv, base = start_synthetic_server()
    print(f"synthetic app on {base}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
