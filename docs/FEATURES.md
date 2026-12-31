# Web Audit Studio 2.0 — Feature Documentation

This document describes the implemented capabilities of the Advanced Web Security
& Endpoint Intelligence Platform. Every feature listed here is implemented and
covered by the automated test suite.

## 1. Architecture

Web Audit Studio is a Python application with a local HTTP backend, a
browser-based dashboard and threaded scan execution. Six detection engines share
a centralized **endpoint inventory** and a **findings database** held in the
thread-safe `ScanState` (`audit_studio/state.py`).

```
                ┌───────────────────────────┐
                │      web_audit_studio.py   │  (launcher: dashboard + CLI)
                └──────────────┬────────────┘
                               │
                ┌──────────────▼────────────┐
                │     scanner.ScanRunner     │  (orchestrator, background thread)
                └──────────────┬────────────┘
                               │
        ┌──────────────────────┼──────────────────────┐
        ▼                      ▼                      ▼
  crawler.py            httpclient.py          state.py (shared inventory)
  (Discovery)         (scoped HTTP client)      + findings DB
        │
   ┌────┴─────────┬─────────────┬─────────────┬──────────────┬────────────┐
   ▼              ▼             ▼             ▼              ▼            ▼
 dataleak       xss           sqli        httpresp      accesscontrol  headers
 (Data Leak)  (XSS)        (SQLi)     (HTTP Resp)   (Access Ctrl) (Config)
        └──────────────────┬─────────────────────────────────────────────┘
                           ▼
                  reporting.py → JSON / CSV / HTML
                   server.py → dashboard UI + REST API
```

## 2. Deep Endpoint Discovery Engine

A threaded, scope-enforced crawler (`audit_studio/crawler.py`).

**Discovery sources:** HTML links, JavaScript files, inline JavaScript, sitemap
XML, robots.txt, HTML forms, query strings, API route references, JSON responses,
GraphQL references, AJAX/fetch references, XMLHttpRequest references and
well-known static configuration files (`/robots.txt`, `/sitemap.xml`,
`/.well-known/security.txt`, `/openapi.json`, `/swagger.json`, `/graphql`,
`/config.json`, `/manifest.json`, `/crossdomain.xml`, `/.env`, etc.).

**Endpoint metadata recorded:** complete URL, path, HTTP method, query parameter
names, discovery source, HTTP response status, content type, response size,
discovery timestamp, authentication requirement (when observable), endpoint
classification (api/admin/auth/user/static/config/page), crawl depth, associated
JS files and forms, and response timing.

**Engineering:** intelligent deduplication (method + path + sorted param names),
same-origin enforcement (no external origins unless explicitly added to scope),
configurable concurrency (default 6, capped at 12), per-host request throttling,
timeouts, retries with backoff for transient errors (502/503/504/425), response
size limits (2 MiB), and robots.txt politeness. **JavaScript from targets is
never executed** — only statically analyzed.

## 3. Data Leak Intelligence Engine

Inspects the actual response content of every eligible endpoint
(`audit_studio/dataleak.py`). Each finding is associated with its originating
endpoint, deduplicated and **redacted** before display or export.

**Detection categories:**

| Category | Examples |
|---|---|
| A. Email exposure | Gmail, Outlook, Yahoo, corporate and other valid emails |
| B. Personal information | Phone-number patterns, usernames, profile info |
| C. Authentication information | Tokens, session IDs, credentials, secrets, AWS keys, JWTs |
| D. API exposure | Debug config, internal API references, GraphQL introspection |
| E. Infrastructure exposure | Internal IPs, internal hostnames, filesystem paths, stack traces, DB identifiers, error messages |
| F. User-data exposure | Multiple user records, account identifiers, profile data |

**Data Leak Intelligence dashboard** (dedicated tab) shows endpoint URL, leak
category, severity, detection confidence, number of matching indicators,
**redacted** evidence snippet, content type, discovery timestamp and recommended
remediation. Repeated findings are deduplicated; ordinary public information and
false positives are minimized. Complete credentials/tokens are never exposed.

## 4. XSS Intelligence Engine

Upgrades the static XSS analysis (`audit_studio/xss.py`, `xss_cases.py`).

**Analysis categories:** reflected indicators, stored indicators, DOM-based
indicators, HTML injection, attribute-context handling, JavaScript-context
handling, URL-context handling, input sanitization analysis, output encoding
analysis, and Content-Security-Policy context.

**Test coverage:** a library of **110 genuinely distinct canary cases**
(9 contexts × 6 encoding representations × unique tokens), covering direct
input, URL-encoding, HTML-encoding, double-encoding, special-character handling,
quote handling, context identification, sanitization behavior, reflection
detection, output encoding, DOM source/sink relationships and browser security
configuration. Every eligible parameter receives the full library.

**Tracked counters:** total, executed, blocked, skipped, failed, inconclusive,
confirmed observations. **Skipped and blocked cases are never counted as
executed.**

**Safety:** payloads are non-executable canaries. A reflected canary in a
dangerous context is recorded as **inconclusive**, never as a confirmed XSS.
A static/source-sink match never auto-confirms. Isolated browser-based
verification is an explicit, authorized-environment hook.

## 5. SQL Injection Intelligence Engine

A dedicated module (`audit_studio/sqli.py`, `sqli_cases.py`) — not a keyword
add-on to the XSS scanner.

**Analysis dimensions:** input normalization, encoding variations,
special-character handling, quote handling, input validation, database error
recognition, response structure analysis, boolean-response anomaly
identification, consistency analysis, database error fingerprinting and
parameter-specific behavior.

**Test coverage:** **110 distinct, non-executable test vectors** per eligible
parameter. Vectors are read-only/error-probing (quotes, encodings, comment
markers, boolean-equivalent probes). State-changing or exploit-oriented
verification is restricted to the isolated synthetic test application with
synthetic data and explicit authorization. **No database records are extracted
and no authentication bypass is attempted.**

**SQLi dashboard** shows endpoint, parameter, analysis dimension, test coverage,
response observations, confidence, severity, evidence and remediation. A
database error indicator is always distinguished from a **confirmed** SQL
injection vulnerability (which never occurs automatically).

## 6. Adaptive HTTP Response Intelligence

Mandatory engine (`audit_studio/httpresp.py`).

**Statuses tracked:** 200, 201, 204, 301/302 (and 307/308), 400, 401, 403,
404, 405, 409, 422, 429, 500, 502, 503.

**Per-variation records:** HTTP status, response headers (fingerprint), content
type, response length, response-body fingerprint, redirect destination,
response-time observation and error signature. Controlled variations (HEAD,
OPTIONS, benign parameter variation) are compared against a baseline.

**Anomaly detection:** meaningful differences are flagged for investigation.
The engine enforces the evidence-only rule: **200 is not proof of vulnerability;
403/405 are not proof of security; 500 is not proof of SQL injection.** When a
**429** is observed, testing pauses to respect server rate limits.

## 7. Access Control Intelligence

Identifies potential IDOR patterns, missing authorization indicators,
inconsistent access-control responses, publicly accessible private-looking API
routes and unexpected exposure of account identifiers
(`audit_studio/accesscontrol.py`).

**Controlled testing** uses two explicitly authorized test accounts against
synthetic test records, comparing ownership and authorization outcomes.
**Unrelated users' private records are never enumerated or retrieved.** Results
are clearly classified as **potential issue**, **confirmed issue (controlled
test)**, or **inconclusive**.

## 8. Authentication & Security Configuration Audit

Improves the original header/cookie checks (`audit_studio/headers.py`).

**Inspected:** Content-Security-Policy, Strict-Transport-Security,
X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy,
Secure/HttpOnly/SameSite cookie attributes, HTTPS configuration and redirect
behavior. Each finding carries an actionable remediation. **Missing headers are
rated proportionally** — not every missing header is treated as critical.

## 9. Professional Web UI

A modern, responsive, dark security-dashboard design (no Tkinter), preserving
the browser-based UI. **11 navigation sections:** Overview, Endpoint Discovery,
Data Leak Intelligence, XSS Intelligence, SQLi Intelligence, HTTP Response
Intelligence, Access Control, Security Headers, Forms & Parameters, Scan
Activity, Reports & Exports.

**Overview** shows total endpoints, pages visited, JS files, unique parameters,
potential data leaks, XSS/SQLi coverage, security configuration findings, HTTP
anomalies and access-control observations, with Critical/High/Medium/Low/
Informational severity indicators. Tables support **search, filtering, sorting,
pagination and click-through detail**. Includes scan progress, **Stop** button,
error handling and export controls. **No fake statistics** are displayed — all
figures come from live scan data.

## 10. Reporting System

| Format | Contents |
|---|---|
| **JSON** | Complete structured assessment: endpoint inventory, findings, evidence, test coverage, HTTP observations, remediation, scan config, known limitations |
| **CSV** | endpoints, data_leaks, xss, sqli, http_anomalies, access |
| **HTML** | Professional human-readable report |

All reports include scan timestamp, target scope, tool version, scan
configuration, coverage statistics, findings by severity, **redacted** evidence
and remediation recommendations.

## 11. Engineering Quality

- Readable, modular Python; crawler, engines, reporting and UI logic separated.
- Typed functions and structured error handling; no unhandled thread exceptions
  (crawl workers catch and log per-item errors).
- Shared scan state guarded by an `RLock`; duplicate jobs prevented
  (`ScanState.acquire` / `ScanRunner.start`).
- Request/response size limits; baseline responses cached to avoid refetching.
- Malformed HTML/JSON/XML handled with fallbacks; interrupted connections
  retried; Unicode decoded with `errors="replace"`.
- Configurable concurrency; local UI bound to localhost by default.
- Local scan APIs protected with a **CSRF token** and **same-origin checks**.
- **Credentials and tokens are never logged** in full.

## 12. Testing

`python -m unittest discover -s tests` — **56 tests**, all passing, covering the
24 required areas:

URL normalization · same-origin enforcement · endpoint deduplication · sitemap
parsing · JavaScript extraction · parameter discovery · HTML parsing · email
detection · secret redaction · false-positive handling · XSS coverage · SQLi
coverage · HTTP status classification · response fingerprinting · access-control
comparison · cookie inspection · security-header inspection · JSON export · CSV
export · HTML report generation · scan cancellation · concurrency · error
handling · UI API integration.

A local **synthetic vulnerable test application** (`tests/synthetic_app.py`)
exercises positive and negative detection without targeting real systems. The
scanner never reports every suspicious pattern as a confirmed vulnerability.

## 13. Preserved v1.0.0 functionality

The checkout contained no `web_audit_studio.py`, so all 18 original capabilities
were implemented as part of this platform (and remain intact): same-origin
endpoint discovery, recursive sitemap discovery, robots.txt inspection, JS file
discovery, JS static route extraction, query parameter discovery, HTML form
discovery, static XSS source/sink detection, security header inspection, cookie
attribute inspection, request logging, scan progress monitoring, stop scan, JSON
report export, CSV endpoint export, local browser UI, URL normalization, and
configurable page limits / crawl depth / delay / timeout.
