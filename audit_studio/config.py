"""Scan configuration model for Web Audit Studio.

A single :class:`ScanConfig` object is shared by the crawler and every detection
engine so that limits, concurrency and scope are enforced consistently.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


@dataclass
class ScanConfig:
    """Central, serializable scan configuration."""

    # --- Scope -----------------------------------------------------------
    target: str = ""
    extra_origins: List[str] = field(default_factory=list)

    # --- Crawl limits ----------------------------------------------------
    max_pages: int = 150
    max_depth: int = 4
    max_js_files: int = 30
    max_endpoints: int = 400

    # --- Network behavior -----------------------------------------------
    delay: float = 0.15           # minimum seconds between requests (per-host)
    timeout: float = 10.0
    retries: int = 2
    retry_backoff: float = 0.5
    max_concurrency: int = 6
    max_response_bytes: int = 2 * 1024 * 1024  # 2 MiB cap per response
    follow_redirects: bool = True
    max_redirects: int = 5
    user_agent: str = (
        "WebAuditStudio/2.0 (+security assessment; local authorized scan)"
    )
    accept_encoding: str = "gzip, deflate"

    # --- Testing policy --------------------------------------------------
    # Number of injection payloads to test per parameter. 0 = use the full
    # injection payload library (10,000+ cases). When set explicitly, this
    # value is the effective per-param cap — the internal max_cases_per_endpoint_param
    # does NOT override it.
    xss_cases_per_param: int = 0
    # Number of SQLi payloads to test per parameter. 0 = use the full SQLi
    # payload library. When set explicitly, this value is the effective
    # per-param cap — the internal max_cases_per_endpoint_param does NOT
    # override it.
    sqli_cases_per_param: int = 0
    # Hard cap on injection cases per endpoint+param combo. 0 = unlimited.
    # Only applies when the user did NOT set an explicit xss_cases_per_param /
    # sqli_cases_per_param (i.e. 0 = full library). Prevents the full 20,000+
    # payload library from being fired at every endpoint×param×vector
    # combination, which causes massive repetition on sites with many endpoints.
    max_cases_per_endpoint_param: int = 300
    # When True, every discovered endpoint is tested — budget caps
    # (max_total_test_requests, max_test_requests_per_endpoint) are removed
    # so no endpoint is skipped due to request limits. Use this to ensure
    # full endpoint coverage. Default False keeps scans bounded on large sites.
    test_all_endpoints: bool = False
    # Global cap on total injection test requests across the entire scan.
    # 0 = unlimited. Prevents the scan from sending an unbounded number of
    # requests when many endpoints × params × vectors are tested.
    max_total_test_requests: int = 5000
    rate_limit_pause: float = 3.0   # pause when 429 observed (seconds)
    # Hard cap on total injection test requests per individual endpoint.
    # 0 = unlimited. Prevents a single endpoint (e.g. a sitemap.xml that was
    # misclassified) from consuming the entire global budget before the scan
    # moves on to other endpoints. With 300 cases per param and several
    # params per endpoint, one endpoint could otherwise eat all 5,000 requests.
    # A bounded default ensures the scan spreads across many endpoints.
    max_test_requests_per_endpoint: int = 500
    # Fuzz delivery vectors applied to every parameter. "query"/"form" use the
    # full selected library; secondary vectors use a capped rotation so vector
    # coverage is added without unbounded request growth.
    fuzz_vectors: tuple = ("query", "form", "header", "json", "path", "hpp")
    # Cases per secondary fuzz vector (0 = use the full selected library).
    # A bounded default keeps vector coverage high without unbounded growth.
    fuzz_cases_per_vector: int = 15

    # --- Access control (explicitly authorized test accounts) -----------
    access_accounts: List[Dict[str, str]] = field(default_factory=list)
    # Only enable active authorization comparison against synthetic records in a
    # controlled test environment with explicit authorization.
    controlled_access_test: bool = False

    # --- Misc -----------------------------------------------------------
    request_logging: bool = True
    # Emit a notification (what / where / payload) for every confirmed
    # vulnerability. Console notification always runs; OS desktop notification
    # is best-effort. Set False to suppress (e.g. unattended runs).
    notify_enabled: bool = True

    # --- Write-point discovery (two-phase injection) ---------------------
    # Before running the (expensive) injection payload library, probe each
    # parameter to confirm it is a *write/fill point* — an endpoint+parameter
    # that accepts user input and reflects it or changes the response.
    # Injection tests then run ONLY on confirmed write points, so payloads are
    # never wasted on endpoints/parameters that ignore input (which previously
    # caused millions of useless payload executions on documentation sites).
    write_point_filter: bool = True
    # Max cross-endpoint (global) parameters write-point-probed per endpoint
    # that has no own parameters. 0 = no cap. Bounds cost on very large sites;
    # the 140 common params are always probed in addition to this cap.
    max_global_params_per_endpoint: int = 10
    # Max endpoints to fetch baseline responses for. 0 = no cap. On large
    # real-world targets (hundreds of endpoints), fetching baselines for every
    # URL eats the time budget before injection can run. Endpoints with
    # parameters are prioritised first; the cap keeps the scan practical.
    max_baseline_fetches: int = 0

    # --- OAST (out-of-band injection) ---------------------------------
    # Callback domain for OAST (out-of-band) injection detection. When set,
    # OAST payloads are sent with this domain substituted as the callback
    # target.  The engine detects OAST by observing response indicators
    # (DNS/connection errors, delays) consistent with an attempted outbound
    # request.  Leave empty to disable OAST payload testing.
    oast_callback_domain: str = ""
    # --- Tamper-script WAF bypass ------------------------------------
    # Named tamper chain to apply to payloads when a WAF is detected.
    # Available chains: space_comment, case_space, mid_space, hex_space,
    # full_bypass, double_encode, char_space, maximum. Empty = no tampering.
    tamper_chain: str = ""
    # Max tampered payloads to test per parameter when WAF is detected.
    # Bounds the extra requests from tamper re-testing.
    max_tampered_cases: int = 30

    def origins(self) -> List[str]:
        """Return the set of authorized origins for this scan."""
        out: List[str] = []
        if self.target:
            o = _origin(self.target)
            if o and o not in out:
                out.append(o)
        for extra in self.extra_origins:
            o = _origin(extra)
            if o and o not in out:
                out.append(o)
        return out

    def is_in_scope(self, url: str) -> bool:
        return _origin(url) in self.origins()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "ScanConfig":
        data = dict(data or {})
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
