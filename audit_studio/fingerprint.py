"""Response fingerprinting helpers for differential analysis."""
from __future__ import annotations

import hashlib
import re
from typing import Dict, Tuple

_WHITESPACE = re.compile(r"\s+")


def normalize_body(body: str) -> str:
    """Collapse whitespace so minor formatting differences do not skew fingerprints."""
    if not body:
        return ""
    return _WHITESPACE.sub(" ", body).strip()


def body_fingerprint(body: str) -> str:
    return hashlib.sha1(normalize_body(body).encode("utf-8", errors="replace")).hexdigest()[:16]


def response_fingerprint(status: int, content_type: str, body: str) -> str:
    return f"{status}:{(content_type or '').split(';')[0].strip()}:{body_fingerprint(body)}"


def error_signature(body: str) -> str:
    """Return a short signature if the body looks like a database/server error."""
    low = (body or "").lower()
    markers = []
    if "sql" in low and ("error" in low or "syntax" in low or "state" in low):
        markers.append("sql_error")
    if "mysql" in low:
        markers.append("mysql")
    if "postgresql" in low or "pg_" in low:
        markers.append("postgres")
    if "ora-" in low:
        markers.append("oracle")
    if "sqlite" in low:
        markers.append("sqlite")
    if "traceback" in low or "exception" in low:
        markers.append("stack_trace")
    if "null pointer" in low:
        markers.append("npe")
    return "|".join(markers)


def response_diff(a: Tuple[int, int, str], b: Tuple[int, int, str]) -> bool:
    """Return True if two (status, length, fingerprint) tuples differ."""
    return a != b
