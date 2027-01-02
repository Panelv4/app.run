"""Authentication & Security Configuration audit.

Inspects security headers and cookie attributes, and provides actionable
remediation. Missing headers are rated proportionally — not every missing header
is a critical vulnerability.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from .models import Finding
from .normalize import origin_of
from .state import ScanState

# Matches a comma that separates two Set-Cookie headers, i.e. a comma
# followed (after optional whitespace) by a cookie name (RFC 6265 token)
# immediately followed by "=".  This avoids splitting on commas that appear
# inside attribute values — most notably the comma in an Expires date such as
# "Expires=Wed, 30 Jun 2027 17:37:49 GMT", which previously caused date
# fragments to be mis-parsed as cookie names.
_COOKIE_BOUNDARY = re.compile(
    r",\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)"
)


def _split_set_cookies(raw: str) -> List[str]:
    """Split a joined ``Set-Cookie`` header value into individual cookies.

    Multiple ``Set-Cookie`` response headers are often collapsed into a single
    comma-separated string.  A naive ``split(",")`` breaks on commas inside
    attribute values (e.g. the comma in an ``Expires`` date), producing
    garbage fragments that look like cookie names.  This splitter only
    treats a comma as a cookie boundary when it is followed by a valid
    cookie-name token and ``=``, leaving attribute-internal commas intact.
    """
    return [part for part in _COOKIE_BOUNDARY.split(raw) if part.strip()]

_HEADER_CHECKS = [
    # (header, severity_if_missing, remediation, requires_https)
    ("content-security-policy", "medium",
     "Deploy a Content-Security-Policy that restricts script/style/image sources to reduce XSS and injection impact.",
     False),
    ("strict-transport-security", "medium",
     "Enable HSTS with a long max-age and includeSubDomains to enforce HTTPS and prevent downgrade.",
     True),
    ("x-content-type-options", "low",
     "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
     False),
    ("x-frame-options", "medium",
     "Set X-Frame-Options: DENY/SAMEORIGIN or use CSP frame-ancestors to prevent clickjacking.",
     False),
    ("referrer-policy", "low",
     "Set a Referrer-Policy (e.g. strict-origin-when-cross-origin) to limit referrer leakage.",
     False),
    ("permissions-policy", "informational",
     "Define a Permissions-Policy to disable unnecessary browser features (camera, microphone, geolocation).",
     False),
]


class SecurityConfigEngine:
    def __init__(self, state: ScanState):
        self.state = state

    # ------------------------------------------------------------------ #
    def _check_headers(self, url: str, headers: Dict[str, str]) -> None:
        is_https = url.lower().startswith("https://")
        origin = origin_of(url)
        for header, severity, remediation, requires_https in _HEADER_CHECKS:
            if requires_https and not is_https:
                continue  # HSTS only meaningful over HTTPS
            if header not in headers:
                self.state.add_finding(Finding(
                    endpoint_url=url,
                    category="Missing Security Header",
                    severity=severity,
                    confidence="High",
                    indicator_count=1,
                    evidence=f"header '{header}' absent",
                    content_type="",
                    engine="security_config",
                    remediation=remediation,
                    details={"header": header, "origin": origin},
                ))

    def _check_cookies(self, url: str, headers: Dict[str, str]) -> None:
        set_cookies = headers.get("set-cookie", "")
        if not set_cookies:
            return
        origin = origin_of(url)
        is_https = url.lower().startswith("https://")
        for raw in _split_set_cookies(set_cookies):
            name = raw.split("=", 1)[0].strip()
            # Skip fragments that don't look like a real cookie (no name=value).
            # This guards against leftover attribute text from a mis-split.
            if not name or "=" not in raw:
                continue
            low = raw.lower()
            if "secure" not in low and is_https:
                self.state.add_finding(Finding(
                    endpoint_url=url, category="Cookie Attribute",
                    severity="medium", confidence="High",
                    evidence=f"cookie '{name}' missing Secure",
                    engine="security_config",
                    remediation="Set the Secure attribute so cookies are only sent over HTTPS.",
                    details={"cookie": name, "origin": origin},
                ))
            if "httponly" not in low:
                self.state.add_finding(Finding(
                    endpoint_url=url, category="Cookie Attribute",
                    severity="medium", confidence="High",
                    evidence=f"cookie '{name}' missing HttpOnly",
                    engine="security_config",
                    remediation="Set HttpOnly to prevent client-side script access to the cookie.",
                    details={"cookie": name, "origin": origin},
                ))
            if "samesite" not in low:
                self.state.add_finding(Finding(
                    endpoint_url=url, category="Cookie Attribute",
                    severity="low", confidence="Medium",
                    evidence=f"cookie '{name}' missing SameSite",
                    engine="security_config",
                    remediation="Set SameSite (Lax or Strict) to mitigate CSRF.",
                    details={"cookie": name, "origin": origin},
                ))

    # ------------------------------------------------------------------ #
    def scan(self) -> Dict[str, Any]:
        self.state.set_phase("security_config")
        self.state.log_activity("Security Configuration audit started", "info")
        origins = set(self.state.config.origins())
        # also audit each origin root if we have a response
        checked = 0
        for url in list(self.state.responses.keys()):
            resp = self.state.responses[url]
            if origin_of(url) in origins:
                self._check_headers(url, resp.headers)
                self._check_cookies(url, resp.headers)
                checked += 1
        # ensure target origin root is audited even if not crawled
        for origin in origins:
            root = origin + "/"
            if root in self.state.responses:
                continue
            try:
                resp = self.state.client.request(root)
                self.state.responses[root] = resp
                self._check_headers(root, resp.headers)
                self._check_cookies(root, resp.headers)
                checked += 1
            except Exception as e:  # noqa: BLE001
                self.state.log_error(f"header audit error {root}: {e}", "security_config")

        # HTTPS configuration
        for origin in origins:
            if not origin.lower().startswith("https://"):
                self.state.add_finding(Finding(
                    endpoint_url=origin,
                    category="HTTPS Configuration",
                    severity="high",
                    confidence="High",
                    evidence="target origin is not HTTPS",
                    engine="security_config",
                    remediation="Serve the application over HTTPS and redirect all HTTP traffic to HTTPS.",
                    details={"origin": origin},
                ))

        self.state.log_activity(
            f"Security Configuration audit complete: {checked} responses checked", "info"
        )
        return {"checked": checked, "findings": len(self.state.findings("security_config"))}
