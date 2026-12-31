# Web Audit Studio — Advanced Web Security Intelligence Platform

**Version 2.0.0** — an in-place upgrade of Web Audit Studio 1.0.0 into a
comprehensive, professional web security & endpoint intelligence platform.

Web Audit Studio discovers a website's attack surface, inspects endpoint
responses, identifies potential information exposure, analyzes injection risks,
evaluates access-control weaknesses and generates actionable security reports —
all from a local, browser-based dashboard.

## Highlights

- **Six interconnected intelligence engines** sharing one endpoint inventory and
  findings database.
- **Deep Endpoint Discovery** from HTML, JavaScript, inline JS, sitemaps,
  robots.txt, forms, query strings, API/GraphQL references, JSON responses and
  well-known config files.
- **Data Leak Intelligence** with 6 detection categories and redacted evidence.
- **XSS Intelligence** — 100+ distinct canary cases per eligible parameter.
- **SQL Injection Intelligence** — 100+ distinct non-executable vectors per
  eligible parameter.
- **Adaptive HTTP Response Intelligence** — fingerprinting, differential
  anomaly detection, 429 rate-limit handling.
- **Access Control Intelligence** — controlled authorization comparison with
  two authorized test accounts.
- **Security Configuration audit** — headers, cookies, HTTPS.
- **Professional dark dashboard** with 11 navigation sections.
- **Reports** — JSON, CSV (6 kinds) and a professional HTML report.
- **Zero third-party dependencies** — Python 3.9+ standard library only.

## Requirements

- Python **3.9+**
- No external packages. `requirements.txt` documents that none are needed.

## Installation

```bash
# 1. Clone / enter the repository
cd app.run

# 2. (Optional) create a virtual environment
python -m venv .venv && source .venv/bin/activate

# 3. No pip install is required. The app uses only the standard library.
```

## Launch instructions

### Dashboard (default)

```bash
python web_audit_studio.py
```

Opens a local dashboard at **http://127.0.0.1:8765** (bound to localhost by
default). Configure the target in the *Start Scan* dialog, then watch progress
and explore results across the 11 sections.

To bind to a specific host/port:

```bash
python web_audit_studio.py --host 0.0.0.0 --port 9000
```

> The UI is a local assessment tool. Keep it bound to `127.0.0.1` unless you
> understand the exposure. State-changing APIs are protected by a CSRF token
> and same-origin checks.

### Headless scan (CLI)

```bash
python web_audit_studio.py --target https://target.example \
    --out reports --max-pages 150 --max-depth 4 --delay 0.15 --concurrency 6
```

Writes `was_report_<id>.json`, `was_report_<id>.html` and per-kind CSV files
(`endpoints`, `data_leaks`, `xss`, `sqli`, `http_anomalies`, `access`) into the
output directory.

## Running the test suite

```bash
python -m unittest discover -s tests
```

56 tests cover normalization, scope enforcement, dedup, sitemap/JS/HTML
parsing, email detection, redaction, false-positive handling, XSS/SQLi
coverage, HTTP status classification, fingerprinting, access-control
comparison, cookie/header inspection, JSON/CSV/HTML export, scan cancellation,
concurrency, error handling and UI API integration. A built-in **synthetic
vulnerable test application** (`tests/synthetic_app.py`) validates detection
logic without touching real systems.

## Project layout

```
web_audit_studio.py         Launcher (dashboard + CLI), preserves v1.0.0 workflow
audit_studio/
  config.py                 ScanConfig (limits, concurrency, scope, policy)
  models.py                 Endpoint, Finding, observations, ScanSummary
  state.py                  Thread-safe shared ScanState (inventory + findings)
  normalize.py              URL normalization & scope helpers
  redaction.py              Secret/credential/PII redaction
  httpclient.py             Scoped, throttled, retrying, size-capped HTTP client
  htmlparse.py              Robust HTML parsing (links/forms/scripts/inline JS)
  sitemap.py                Sitemap + robots.txt parsing
  jsextract.py              Static JS route/reference extraction
  crawler.py                Deep Endpoint Discovery Engine
  dataleak.py               Data Leak Intelligence Engine
  xss_cases.py / xss.py     XSS case library (110) + XSS Intelligence Engine
  sqli_cases.py / sqli.py   SQLi case library (110) + SQLi Intelligence Engine
  fingerprint.py            Response fingerprinting & error signatures
  httpresp.py               Adaptive HTTP Response Intelligence Engine
  accesscontrol.py          Access Control Intelligence Engine
  headers.py                Security headers & cookie audit
  reporting.py              JSON / CSV / HTML report generation
  scanner.py                Scan orchestrator (threaded, cooperative cancel)
  server.py                 Local web server: UI + REST API (CSRF-protected)
  static/                   Dashboard (index.html, app.js, styles.css)
tests/                      Automated test suite + synthetic app
docs/FEATURES.md            Detailed feature documentation
```

See **docs/FEATURES.md** for full feature documentation, engine details,
detection categories and the engineering-quality guarantees.
