"""Vulnerability notification dispatcher.

Whenever an engine confirms a finding, :func:`notify_finding` emits a
notification consisting of the three things the user asked for:

* **what** was found  — the finding category and severity,
* **where**          — the endpoint URL (and parameter / vector when relevant),
* **with what**      — the payload that triggered the confirmation (for
  injection findings); for non-injection findings the triggering indicator /
  evidence is shown instead.

Notifications are emitted to the console (always, dependency-free) and, as a
best-effort enhancement, to the OS desktop notification system
(``notify-send`` on Linux, ``osascript`` on macOS, ``PowerShell`` on Windows).
The desktop notification is entirely optional and degrades gracefully when the
platform has no notifier or the binary is absent — the console notification is
the authoritative channel and always runs.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from typing import Optional, Set

from .models import Finding

# In-memory set of already-notified finding keys. This guards against an engine
# accidentally recording the same vulnerability twice (duplicate notifications)
# without changing how findings themselves are stored.
_notified: Set[str] = set()

# Maximum length of the payload/evidence line shown in a desktop notification.
_DESKTOP_TRUNCATE = 160


def _finding_key(f: Finding) -> str:
    """A stable identity for a finding, used to de-duplicate notifications."""
    d = f.details or {}
    return "|".join(
        str(d.get(k, "") or "")
        for k in ("parameter", "vector", "indicator", "case_id")
    )


def format_finding(f: Finding) -> str:
    """Build the full multi-line console notification for a finding.

    The layout is always: a header line with *what* + severity, a *where*
    line with the endpoint and the parameter/vector when present, and a
    *payload* (or indicator/evidence) line.
    """
    d = f.details or {}
    lines = []

    # ---- what -------------------------------------------------------- #
    header = f"[VULNERABILITY FOUND] {f.category}  [{f.severity}]"
    lines.append(header)

    # ---- where ------------------------------------------------------- #
    where = f.endpoint_url
    detail_bits = []
    param = d.get("parameter")
    if param:
        detail_bits.append(f"parameter: {param}")
    vector = d.get("vector")
    if vector:
        detail_bits.append(f"vector: {vector}")
    if detail_bits:
        where += "  ·  " + "  ·  ".join(detail_bits)
    lines.append(f"Where:    {where}")

    # ---- with what --------------------------------------------------- #
    payload = d.get("payload")
    if payload:
        lines.append(f"Payload:  {payload}")
    else:
        indicator = d.get("indicator")
        if indicator:
            lines.append(f"Indicator: {indicator}")
        elif f.evidence:
            lines.append(f"Evidence: {f.evidence}")
        else:
            lines.append("Indicator: (see finding detail)")

    return "\n".join(lines)


def _desktop_summary(f: Finding) -> str:
    """A single-line summary suitable for an OS desktop notification."""
    d = f.details or {}
    param = d.get("parameter")
    loc = f.endpoint_url if not param else f"{f.endpoint_url} ({param})"
    payload = d.get("payload") or d.get("indicator") or f.evidence or ""
    if len(payload) > _DESKTOP_TRUNCATE:
        payload = payload[: _DESKTOP_TRUNCATE - 3] + "..."
    tail = f" — {payload}" if payload else ""
    return f"{f.category} on {loc}{tail}"


def _emit_desktop(title: str, body: str) -> None:
    """Best-effort OS desktop notification; never raises."""
    try:
        if sys.platform == "darwin":
            script = f'display notification "{body}" with title "{title}"'
            subprocess.run(
                ["osascript", "-e", script],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=5,
            )
            return
        if sys.platform.startswith("win"):
            subprocess.run(
                [
                    "powershell", "-NoProfile", "-Command",
                    f'[System.Windows.Forms.MessageBox]::Show("{body}", "{title}")',
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=5,
            )
            return
        # Linux / other: notify-send (libnotify).
        if shutil.which("notify-send"):
            subprocess.run(
                ["notify-send", title, body],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=5,
            )
    except Exception:  # noqa: BLE001 — desktop notification is strictly optional
        pass


def notify_finding(f: Finding) -> None:
    """Emit a vulnerability notification for ``f``.

    Always writes the full formatted notification to the console (stdout) and
    attempts an OS desktop notification. Duplicate notifications for the same
    finding are suppressed.
    """
    key = _finding_key(f)
    if key in _notified:
        return
    _notified.add(key)

    text = format_finding(f)
    # Console notification (authoritative, always runs).
    print(text, flush=True)
    sys.stdout.flush()

    # Best-effort desktop notification.
    _emit_desktop(f"Web Audit Studio — {f.category}", _desktop_summary(f))
