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
    """Return a short signature if the body looks like a genuine database error.

    Only real database error phrases are matched. Loose terms such as
    ``state``, ``exception``, ``traceback`` or ``null pointer`` are deliberately
    *not* treated as database errors: a generic server error page, a stack trace
    or ordinary application text that happens to contain those words must not be
    mistaken for a SQL injection indicator (that would be a false positive).
    """
    low = (body or "").lower()
    markers = []
    # Specific, unambiguous database error phrases only.
    if ("sql syntax" in low or "sqlstate" in low
            or "syntax error in sql" in low
            or "error in your sql" in low
            or "sql error" in low):
        markers.append("sql_error")
    if "mysql" in low and ("error" in low or "syntax" in low):
        markers.append("mysql")
    if ("postgresql" in low or "pg_query" in low
            or "pg_exec" in low or "pg_prepare" in low
            or "syntax error at or near" in low
            or "error:  syntax error" in low
            or "pg_" in low and "syntax error" in low):
        markers.append("postgres")
    if "ora-" in low:
        markers.append("oracle")
    if "sqlite" in low and ("error" in low or "syntax" in low):
        markers.append("sqlite")
    return "|".join(markers)


def response_diff(a: Tuple[int, int, str], b: Tuple[int, int, str]) -> bool:
    """Return True if two (status, length, fingerprint) tuples differ."""
    return a != b
