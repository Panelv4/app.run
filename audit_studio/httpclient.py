"""Scoped HTTP client with throttling, retries, size limits and scope checks.

Built on the standard library only. Every request is checked against the
authorized scope; out-of-scope origins are never contacted.
"""
from __future__ import annotations

import gzip
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from typing import Dict, Optional
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import urlencode, urlsplit

from .config import ScanConfig
from .normalize import normalize_url, origin_of


@dataclass
class Response:
    url: str
    status: int
    headers: Dict[str, str]
    body: str
    content_type: str
    length: int
    elapsed_ms: float
    final_url: str
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 400


# Statuses worth retrying as transient. 429/500 are intentionally excluded:
# 429 must be surfaced so the engines can pause, and 500 is a legitimate
# response the response-intelligence engines need to inspect.
_TRANSIENT_STATUS = {425, 502, 503, 504}


class ScopeError(Exception):
    pass


class ScopedHttpClient:
    """Throttled, retrying, size-capped HTTP client restricted to scope."""

    def __init__(self, config: ScanConfig):
        self.config = config
        self._scope = set(config.origins())
        self._last_request: Dict[str, float] = {}
        self._lock = __import__("threading").Lock()
        self._context = ssl.create_default_context()
        self._context.check_hostname = False
        self._context.verify_mode = ssl.CERT_NONE
        self.requests_made = 0

    # ------------------------------------------------------------------ #
    def _throttle(self, origin: str) -> None:
        delay = self.config.delay
        with self._lock:
            last = self._last_request.get(origin, 0.0)
            wait = last + delay - time.time()
        if wait > 0:
            time.sleep(wait)
        with self._lock:
            self._last_request[origin] = time.time()

    def is_in_scope(self, url: str) -> bool:
        return origin_of(url) in self._scope

    def add_origin(self, url: str) -> None:
        with self._lock:
            self._scope.add(origin_of(url))

    # ------------------------------------------------------------------ #
    def request(
        self,
        url: str,
        method: str = "GET",
        params: Optional[Dict[str, str]] = None,
        data: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        raw_body: Optional[bytes] = None,
        allow_redirects: Optional[bool] = None,
        timeout: Optional[float] = None,
    ) -> Response:
        url = normalize_url(url)
        if not self.is_in_scope(url):
            raise ScopeError(f"out of scope: {url}")

        if params:
            sep = "&" if urlsplit(url).query else ""
            url = url + sep + urlencode(params)

        body = None
        if raw_body is not None:
            body = raw_body
        elif data is not None:
            body = urlencode(data).encode("utf-8")

        req_headers = {
            "User-Agent": self.config.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": self.config.accept_encoding,
            "Connection": "close",
        }
        if headers:
            req_headers.update(headers)

        timeout = timeout or self.config.timeout
        allow_redirects = (
            self.config.follow_redirects if allow_redirects is None else allow_redirects
        )

        last_err = ""
        attempts = self.config.retries + 1
        for attempt in range(attempts):
            self._throttle(origin_of(url))
            start = time.time()
            req = urlrequest.Request(url, data=body, method=method, headers=req_headers)
            handlers = []
            if allow_redirects:
                handlers.append(urlrequest.HTTPRedirectHandler())
            else:
                handlers.append(_NoRedirectHandler())
            opener = urlrequest.build_opener(
                *handlers,
                _HTTPSHandler(self._context),
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    raw = self._read_capped(resp)
                    return self._build(
                        url, resp, raw, start, resp.geturl()
                    )
            except urlerror.HTTPError as e:
                raw = self._read_capped(e)
                resp = e
                result = self._build(url, resp, raw, start, resp.geturl(), status=e.code)
                if e.code not in _TRANSIENT_STATUS:
                    return result
                last_err = f"HTTP {e.code}"
            except (urlerror.URLError, socket.timeout, ConnectionError, OSError) as e:
                last_err = f"{type(e).__name__}: {e}"
            if attempt < attempts - 1:
                time.sleep(self.config.retry_backoff * (attempt + 1))

        return Response(
            url=url,
            status=0,
            headers={},
            body="",
            content_type="",
            length=0,
            elapsed_ms=(time.time() - start) * 1000,
            final_url=url,
            error=last_err or "request failed",
        )

    # ------------------------------------------------------------------ #
    def _read_capped(self, resp) -> bytes:
        limit = self.config.max_response_bytes
        chunks = []
        total = 0
        read = getattr(resp, "read", None)
        if read is None:
            return b""
        while True:
            chunk = read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total >= limit:
                break
        return b"".join(chunks)[:limit]

    def _decompress(self, raw: bytes, encoding: str) -> bytes:
        encoding = (encoding or "").lower()
        try:
            if "gzip" in encoding:
                return gzip.decompress(raw)
            if "deflate" in encoding:
                return zlib.decompress(raw)
        except Exception:
            return raw
        return raw

    def _build(self, url, resp, raw, start, final_url, status=None) -> Response:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        encoding = headers.get("content-encoding", "")
        raw = self._decompress(raw, encoding)
        content_type = headers.get("content-type", "")
        charset = "utf-8"
        if "charset=" in content_type:
            charset = content_type.split("charset=")[-1].split(";")[0].strip()
        try:
            body = raw.decode(charset, errors="replace")
        except (LookupError, TypeError):
            body = raw.decode("utf-8", errors="replace")
        code = status if status is not None else getattr(resp, "status", 0) or getattr(resp, "code", 0)
        with self._lock:
            self.requests_made += 1
        return Response(
            url=url,
            status=code,
            headers=headers,
            body=body,
            content_type=content_type,
            length=len(raw),
            elapsed_ms=(time.time() - start) * 1000,
            final_url=normalize_url(final_url),
        )


class _NoRedirectHandler(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class _HTTPSHandler(urlrequest.HTTPSHandler):
    def __init__(self, context):
        super().__init__(context=context)
