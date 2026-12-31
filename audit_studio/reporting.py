"""Reporting: JSON, CSV and HTML export of a completed assessment."""
from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List

from . import __version__, __product__
from .models import SEVERITIES
from .state import ScanState


def build_json_report(state: ScanState) -> Dict[str, Any]:
    endpoints = state.endpoints()
    findings = state.findings()
    data_leaks = [f for f in findings if f.engine == "data_leak"]
    sec_findings = [f for f in findings if f.engine == "security_config"]
    xss = state.xss()
    sqli = state.sqli()
    http = state.http()
    access = state.access()

    def coverage(obs) -> Dict[str, int]:
        c = {"total": len(obs), "executed": 0, "blocked": 0, "skipped": 0,
             "failed": 0, "inconclusive": 0, "confirmed_observation": 0}
        for o in obs:
            if o.status in ("executed", "inconclusive", "confirmed_observation"):
                c["executed"] += 1
            if o.status in ("blocked", "skipped", "failed", "inconclusive",
                            "confirmed_observation"):
                c[o.status] += 1
        return c

    return {
        "tool": __product__,
        "version": __version__,
        "scan_id": state.scan_id,
        "scan_timestamp": state.started_at,
        "target": state.config.target,
        "scope": state.config.origins(),
        "scan_configuration": state.config.to_dict(),
        "coverage": {
            "endpoints": len(endpoints),
            "data_leaks": len(data_leaks),
            "xss": coverage(xss),
            "sqli": coverage(sqli),
            "http_observations": len(http),
            "access_observations": len(access),
            "security_findings": len(sec_findings),
        },
        "findings_by_severity": severity_counts(findings),
        "endpoints": [e.to_dict() for e in endpoints],
        "findings": [f.to_dict() for f in findings],
        "xss_observations": [o.to_dict() for o in xss],
        "sqli_observations": [o.to_dict() for o in sqli],
        "http_observations": [o.to_dict() for o in http],
        "access_observations": [o.to_dict() for o in access],
        "headers": state.headers(),
        "cookies": state.cookies(),
        "forms": [f.to_dict() for f in state.forms()],
        "errors": state.errors(),
        "known_limitations": _limitations(state),
    }


def severity_counts(findings) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _limitations(state: ScanState) -> List[str]:
    return [
        "Reflection/error indicators are evidence for investigation, not confirmed vulnerabilities.",
        "XSS observations are non-executable canary verifications; browser execution was not performed.",
        "SQLi analysis uses passive, non-state-changing vectors; no records were extracted.",
        "HTTP status codes are not proof of security or vulnerability on their own.",
        "Access-control active comparison requires controlled test accounts and authorization.",
        "Findings may include false positives and require manual review.",
    ]


# --------------------------------------------------------------------------- #
# CSV
# --------------------------------------------------------------------------- #
def build_csv(state: ScanState, kind: str) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    if kind == "endpoints":
        writer.writerow(["url", "path", "method", "params", "source", "status",
                         "content_type", "response_size", "classification", "depth",
                         "requires_auth"])
        for e in state.endpoints():
            writer.writerow([e.url, e.path, e.method, ";".join(e.params), e.source,
                             e.status if e.status is not None else "", e.content_type,
                             e.response_size, e.classification, e.depth,
                             e.requires_auth if e.requires_auth is not None else ""])
    elif kind == "data_leaks":
        writer.writerow(["endpoint", "category", "severity", "confidence",
                         "indicator_count", "evidence", "content_type", "remediation"])
        for f in state.findings("data_leak"):
            writer.writerow([f.endpoint_url, f.category, f.severity, f.confidence,
                             f.indicator_count, f.evidence, f.content_type, f.remediation])
    elif kind == "xss":
        writer.writerow(["endpoint", "parameter", "case_id", "case_name", "category",
                         "status", "executed", "reflection", "notes"])
        for o in state.xss():
            writer.writerow([o.endpoint_url, o.parameter, o.case_id, o.case_name,
                             o.category, o.status, o.executed, o.reflection, o.notes])
    elif kind == "sqli":
        writer.writerow(["endpoint", "parameter", "case_id", "case_name", "dimension",
                         "status", "executed", "notes", "evidence"])
        for o in state.sqli():
            writer.writerow([o.endpoint_url, o.parameter, o.case_id, o.case_name,
                             o.category, o.status, o.executed, o.notes, o.evidence])
    elif kind == "http_anomalies":
        writer.writerow(["endpoint", "test_name", "status", "content_type", "length",
                         "body_fingerprint", "redirect", "elapsed_ms", "error_signature"])
        for o in state.http():
            writer.writerow([o.endpoint_url, o.test_name, o.status, o.content_type,
                             o.length, o.body_fingerprint, o.redirect_destination,
                             round(o.elapsed_ms, 2), o.error_signature])
    elif kind == "access":
        writer.writerow(["endpoint", "account_a", "account_b", "status", "evidence", "notes"])
        for o in state.access():
            writer.writerow([o.endpoint_url, o.account_a, o.account_b, o.status,
                             o.evidence, o.notes])
    else:
        writer.writerow(["error: unknown export kind"])
        writer.writerow([kind])
    return buffer.getvalue()


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
_SEV_COLOR = {
    "critical": "#ff4d4f", "high": "#ff7a45", "medium": "#faad14",
    "low": "#1890ff", "informational": "#8c8c8c",
}


def build_html_report(state: ScanState) -> str:
    findings = state.findings()
    endpoints = state.endpoints()
    summary = state.summary()
    counts = severity_counts(findings)

    def esc(s: str) -> str:
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    rows_findings = "".join(
        f"<tr><td>{esc(f.endpoint_url)}</td><td>{esc(f.category)}</td>"
        f"<td style='color:{_SEV_COLOR.get(f.severity, '#888')}'>{esc(f.severity)}</td>"
        f"<td>{esc(f.confidence)}</td><td>{esc(f.evidence)}</td>"
        f"<td>{esc(f.remediation)}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='6'>No findings</td></tr>"

    rows_endpoints = "".join(
        f"<tr><td>{esc(e.method)}</td><td>{esc(e.path)}</td><td>{esc(e.source)}</td>"
        f"<td>{esc(e.status if e.status is not None else '')}</td>"
        f"<td>{esc(e.classification)}</td><td>{esc(';'.join(e.params))}</td></tr>"
        for e in endpoints
    ) or "<tr><td colspan='6'>No endpoints</td></tr>"

    xss = state.xss()
    sqli = state.sqli()
    xss_cov = _cov_text(xss)
    sqli_cov = _cov_text(sqli)

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{esc(__product__)} Report</title>
<style>
body{{font-family:Arial,sans-serif;background:#0f1115;color:#e6e6e6;margin:32px;}}
h1,h2{{color:#7c9cff;}} table{{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px;}}
th,td{{border:1px solid #2a2f3a;padding:8px;text-align:left;vertical-align:top;}}
th{{background:#1a1f2b;color:#9fb0d0;}} tr:nth-child(even){{background:#151922;}}
.card{{background:#151922;border:1px solid #2a2f3a;border-radius:8px;padding:16px;margin:12px 0;}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;}}
.stat{{background:#151922;border:1px solid #2a2f3a;border-radius:8px;padding:14px;}}
.stat b{{font-size:24px;color:#7c9cff;}} .sev{{display:inline-block;padding:2px 8px;border-radius:4px;margin-right:6px;}}
.footer{{color:#6b7280;font-size:12px;margin-top:24px;}}
</style></head><body>
<h1>{esc(__product__)} — Security Assessment Report</h1>
<div class="card">
<b>Scan ID:</b> {esc(state.scan_id)} &nbsp; <b>Target:</b> {esc(state.config.target)}<br>
<b>Tool:</b> {esc(__product__)} {esc(__version__)} &nbsp; <b>Status:</b> {esc(state.status)}<br>
<b>Scope:</b> {', '.join(esc(o) for o in state.config.origins())}
</div>
<div class="card"><b>Coverage statistics</b>
<div class="grid">
<div class="stat"><b>{summary.endpoints}</b><br>Endpoints</div>
<div class="stat"><b>{summary.pages_visited}</b><br>Pages visited</div>
<div class="stat"><b>{summary.js_files}</b><br>JS files</div>
<div class="stat"><b>{summary.unique_params}</b><br>Unique params</div>
<div class="stat"><b>{summary.data_leaks}</b><br>Data leaks</div>
<div class="stat"><b>{len(xss)}</b><br>XSS cases</div>
<div class="stat"><b>{len(sqli)}</b><br>SQLi cases</div>
<div class="stat"><b>{summary.http_anomalies}</b><br>HTTP observations</div>
</div></div>
<div class="card"><b>Findings by severity</b><br>
{''.join(f'<span class="sev" style="background:{ _SEV_COLOR.get(s, "#888")};color:#fff">{s}: {counts.get(s,0)}</span>' for s in SEVERITIES)}
</div>
<div class="card"><b>Test coverage</b><br>XSS: {esc(xss_cov)}<br>SQLi: {esc(sqli_cov)}</div>
<h2>Findings</h2>
<table><tr><th>Endpoint</th><th>Category</th><th>Severity</th><th>Confidence</th><th>Evidence</th><th>Remediation</th></tr>
{rows_findings}</table>
<h2>Endpoint Inventory</h2>
<table><tr><th>Method</th><th>Path</th><th>Source</th><th>Status</th><th>Class</th><th>Params</th></tr>
{rows_endpoints}</table>
<div class="card"><b>Known limitations</b><ul>
{''.join(f'<li>{esc(l)}</li>' for l in _limitations(state))}
</ul></div>
<div class="footer">Generated by {esc(__product__)} {esc(__version__)}. Evidence is redacted; findings require manual review.</div>
</body></html>"""


def _cov_text(obs) -> str:
    total = len(obs)
    executed = sum(1 for o in obs if o.status in ("executed", "inconclusive", "confirmed_observation"))
    inconclusive = sum(1 for o in obs if o.status == "inconclusive")
    blocked = sum(1 for o in obs if o.status == "blocked")
    skipped = sum(1 for o in obs if o.status == "skipped")
    failed = sum(1 for o in obs if o.status == "failed")
    return (f"{total} total cases, {executed} executed, {inconclusive} inconclusive, "
            f"{blocked} blocked, {skipped} skipped, {failed} failed")
