"""Redaction of sensitive evidence.

Any credential-like, token-like or personal value must pass through
:func:`redact_text` before it reaches the dashboard or an exported report.
"""
from __future__ import annotations

import re
from typing import List

# Long secret-looking tokens (keep first 2 and last 2 chars visible).
_TOKEN_RE = re.compile(
    r"(?i)\b((?:api[_-]?key|apikey|secret|token|access[_-]?token|auth[_-]?token"
    r"|client[_-]?secret|password|passwd|private[_-]?key|session[_-]?id)"
    r"[\"'\s:=]{1,4})([A-Za-z0-9_\-]{6,})\b"
)

# JWT
_JWT_RE = re.compile(r"\bey[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b")

# Long hex / base64-ish blobs that look like secrets (keep a prefix).
_HEX_RE = re.compile(r"\b[a-f0-9]{32,}\b")

# Email: mask the local part, keep the domain.
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Phone-like: keep the country/area prefix, mask the rest.
_PHONE_RE = re.compile(r"(?<!\d)(\+?\d{1,3}[\s.\-]?)(\d{3}[\s.\-]?)\d{3}[\s.\-]?\d{4}(?!\d)")

# Authorization headers
_AUTH_HEADER_RE = re.compile(r"(?i)(bearer\s+)([A-Za-z0-9_\-\.=]{12,})")


def _mask_middle(value: str, visible: int = 2) -> str:
    if len(value) <= visible * 2 + 1:
        return "*" * len(value)
    return value[:visible] + "*" * (len(value) - visible * 2) + value[-visible:]


def redact_text(text: str, max_length: int = 240) -> str:
    """Redact sensitive patterns and cap length for evidence display."""
    if not text:
        return ""
    out = _TOKEN_RE.sub(lambda m: m.group(1) + _mask_middle(m.group(2)), text)
    out = _JWT_RE.sub(lambda m: _mask_middle(m.group(0)), out)
    out = _AUTH_HEADER_RE.sub(lambda m: m.group(1) + _mask_middle(m.group(2)), out)
    out = _HEX_RE.sub(lambda m: _mask_middle(m.group(0)), out)
    out = _EMAIL_RE.sub(lambda m: _redact_email(m.group(0)), out)
    out = _PHONE_RE.sub(lambda m: m.group(1) + m.group(2) + "****", out)
    out = out.replace("\n", " ")
    out = re.sub(r"\s+", " ", out).strip()
    if len(out) > max_length:
        out = out[: max_length - 1] + "…"
    return out


def _redact_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if len(local) <= 1:
        masked = "*"
    else:
        masked = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked}@{domain}"


def redact_value(value: str) -> str:
    """Redact a single sensitive value (used for param values/tokens)."""
    return redact_text(value, max_length=200)


def redact_indicators(items: List[str]) -> List[str]:
    return [redact_text(i) for i in items]
