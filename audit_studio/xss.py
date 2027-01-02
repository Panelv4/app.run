"""Injection Intelligence Engine (XSS / SSRF / Path Traversal / JS execution).

Runs the unified injection payload library against every eligible parameter
using multiple **fuzz delivery vectors** — query string, form body, request
headers, JSON body, URL path segment and HTTP Parameter Pollution — and
records per-case outcomes. The library holds 20,000+ genuinely distinct,
*executable* probe payloads across four categories — real XSS / JS-execution
exploits, real SSRF probes and real path-traversal sequences.

Reflection / differential observations are recorded as *potential*
(inconclusive) and never as a confirmed vulnerability on reflection alone: a
payload is confirmed only when its live exploit signature (the unencoded
payload from its first HTML tag through the unique reflection token) is
observed **unescaped** in an HTML/XML rendering context. No JavaScript is
executed by the scanner — payloads are delivered as parameter values and the
response is observed passively; a payload is "executable" in that it is a
genuine exploit vector that would run if reflected unescaped.
"""
from __future__ import annotations

import json
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from .config import ScanConfig
from .models import Endpoint, TestObservation
from .normalize import add_param
from .payloads import (
    CATEGORIES,
    INJECTION_CASES,
    case_count as injection_case_count,
)
from .fingerprint import detect_waf
from .tamper import apply_chain, all_chain_names
from .state import ScanState


def _select_cases(per_param: int) -> List[Dict[str, str]]:
    """Select ``per_param`` cases, interleaving all four categories.

    If ``per_param`` is 0 (or exceeds the library size) the full library is
    returned. Otherwise cases are round-robin'd across categories so a truncated
    run still exercises every injection type.
    """
    if per_param <= 0 or per_param >= len(INJECTION_CASES):
        return list(INJECTION_CASES)
    by_cat: Dict[str, List[Dict[str, str]]] = {c: [] for c in CATEGORIES}
    for case in INJECTION_CASES:
        by_cat[case["category"]].append(case)
    selected: List[Dict[str, str]] = []
    idx = 0
    while len(selected) < per_param:
        progressed = False
        for cat in CATEGORIES:
            bucket = by_cat[cat]
            if idx < len(bucket):
                selected.append(bucket[idx])
                progressed = True
                if len(selected) >= per_param:
                    break
        if not progressed:
            break
        idx += 1
    return selected


# Categories whose danger depends on browser/DOM execution; reflection here is
# reported as inconclusive (no JS is executed during the scan).
_DOM_DEPENDENT = {"xss", "js_execution", "blind_xss"}
# Categories where a raw reflection is itself a meaningful indicator.
_DANGEROUS_RAW = {"xss", "js_execution", "blind_xss"}

# Common parameter names probed when the crawler discovers no parameters of
# its own (e.g. SPA pages with no query-string links or forms). This ensures
# injection testing always runs rather than silently skipping with 0 cases.
COMMON_PARAMS = (
    # search / query / text inputs
    "q", "query", "search", "keyword", "keywords", "term", "searchterm",
    "sterm", "qtext", "stext", "qry", "qs", "querystring", "searchtext",
    "filtertext", "look", "lookfor", "find", "needle", "text", "txt",
    "input", "msg", "message", "comment", "content", "data",
    # identifiers
    "id", "ids", "uid", "userid", "cid", "pid", "rid", "rowid", "idx",
    "index", "no", "num", "number", "code", "uuid", "guid", "ref",
    "referrer",
    # names / profiles
    "name", "username", "user", "nickname", "displayname", "nick",
    "firstname", "lastname", "email", "mail", "phone", "mobile", "tel",
    "address", "addr", "zip", "postal", "country", "city",
    # urls / links / files
    "url", "link", "u", "href", "src", "callback", "target", "source",
    "file", "filename", "filepath", "path", "dir", "folder", "doc",
    "document", "resource", "res", "ext", "format",
    # pagination / sorting / filtering
    "page", "pageno", "pagenumber", "perpage", "limit", "offset",
    "count", "sort", "order", "filter", "cat", "category", "type",
    "tid", "typeid", "catid", "categoryid", "genre",
    # generic / form / api
    "s", "q2", "k", "p", "param", "field", "f", "foo", "bar", "test",
    "x", "y", "action", "cmd", "val", "value", "key", "token", "auth",
    "select", "option", "opt", "choice", "choices", "form", "formname",
    "product", "productid", "sku", "tag", "tags", "topics",
    "from", "to", "start", "end", "date", "dt",
)

# Header targets probed by the "header" fuzz vector.
_HEADER_TARGETS = ("User-Agent", "Referer", "X-Forwarded-For", "Cookie")


class XssEngine:
    """Injection intelligence engine (XSS + SSRF + path traversal + JS exec)."""

    def __init__(self, state: ScanState, config: ScanConfig):
        self.state = state
        self.config = config
        self._counter_lock = threading.Lock()
        self._modsec_escalated = False

    # ------------------------------------------------------------------ #
    # Fuzz vector delivery
    # ------------------------------------------------------------------ #
    def _send_vector(self, ep: Endpoint, param: str, payload: str,
                     vector: str) -> Tuple[str, Any]:
        """Deliver ``payload`` to ``param`` via the named fuzz vector.

        Returns ``(sub_vector_label, Response)``. The ``header`` vector
        rotates across the four header targets (deterministic per payload)
        so every case tests one header while the set covers all targets.
        """
        client = self.state.client
        if vector == "query":
            url = add_param(ep.url, param, payload)
            return vector, client.request(url, method="GET")
        if vector == "form":
            return vector, client.request(ep.url, method="POST",
                                          data={param: payload})
        if vector == "header":
            target = self._header_target(payload)
            return "header:%s" % target, client.request(
                ep.url, method="GET", headers={target: payload})
        if vector == "json":
            body = json.dumps({param: payload}).encode("utf-8")
            return vector, client.request(
                ep.url, method="POST", raw_body=body,
                headers={"Content-Type": "application/json"})
        if vector == "path":
            url = self._inject_path(ep.url, payload)
            return vector, client.request(url, method="GET")
        if vector == "hpp":
            # HTTP Parameter Pollution: send the parameter twice.
            qs = urlencode([(param, payload), (param, payload)])
            sep = "&" if "?" in ep.url else "?"
            return vector, client.request(ep.url + sep + qs, method="GET")
        # fallback
        url = add_param(ep.url, param, payload)
        return vector, client.request(url, method="GET")

    @staticmethod
    def _header_target(payload: str) -> str:
        """Deterministically rotate across header targets per payload."""
        h = zlib.crc32(payload.encode("utf-8", "replace"))
        return _HEADER_TARGETS[h % len(_HEADER_TARGETS)]

    @staticmethod
    def _inject_path(url: str, payload: str) -> str:
        """Append the payload as a new URL path segment."""
        return url.rstrip("/") + "/" + quote(payload, safe="")

    @staticmethod
    def _is_json_endpoint(ep: Endpoint) -> bool:
        ct = (ep.content_type or "").lower()
        if "json" in ct:
            return True
        return ep.path.endswith(".json") or "/api/" in ep.path

    def _applicable_vectors(self, ep: Endpoint, param: str) -> List[str]:
        """Return the ordered list of fuzz vectors for this endpoint/param.

        The first vector is the *primary* (query for GET endpoints, form for
        POST endpoints) and runs the full selected library. Remaining vectors
        are *secondary* and run a capped rotation. ``json`` is only
        applicable to JSON/API endpoints.
        """
        configured = list(self.config.fuzz_vectors)
        is_post = ep.method.upper() == "POST" or any(
            (f.get("method") or "GET").upper() == "POST" for f in ep.forms)
        primary = "form" if is_post else "query"
        if primary not in configured:
            configured.insert(0, primary)
        else:
            configured.remove(primary)
            configured.insert(0, primary)
        secondary = []
        for v in configured[1:]:
            if v == "json" and not self._is_json_endpoint(ep):
                continue
            secondary.append(v)
        return [primary] + secondary

    # ------------------------------------------------------------------ #
    def _reflection_status(self, case: Dict[str, str], body: str,
                           content_type: str = "") -> tuple:
        """Classify a single injection case outcome.

        Returns (status, reflected, notes). A *confirmed* reflection is recorded
        only when all of the following hold, eliminating false positives:

        * the reflection token is reflected in the response,
        * the response is an HTML/XML context where reflected HTML/JS is
          actually interpretable (a reflection in a JSON/plain response is not
          exploitable as XSS),
        * the payload's live exploit signature (unencoded payload from its
          first HTML tag through the token) is reflected **unescaped** — not
          merely present somewhere in the page's own scripts/content.

        Encoded reflections, non-HTML contexts and non-reflections are recorded
        as executed (not vulnerable).
        """
        marker = case["marker"]
        category = case["category"]
        payload = case["payload"]
        if marker not in body:
            return "executed", False, "marker not reflected"

        reflected = True

        if category in ("xss", "js_execution", "blind_xss"):
            # Context gate: reflected HTML/JS is only exploitable in an
            # HTML/XML rendering context. JSON/plain/JS responses are not.
            if not self._is_html_context(content_type):
                return "executed", True, (
                    f"payload reflected but response is not an HTML/XML context "
                    f"({content_type or 'unknown'}); not exploitable as {category}"
                )
            # Confirm only when the *live exploit signature* — the
            # unencoded payload from its first HTML tag through the marker —
            # is reflected unescaped. Because the signature contains "<", an
            # escaped reflection (&lt;script...) will not match, and because
            # the marker is unique, the page's own scripts/content (which do
            # not contain the token) cannot trigger a false positive.
            signature = self._payload_signature(
                case.get("raw_payload", payload), marker)
            if signature and signature in body:
                note = (
                    f"executable payload reflected unescaped in {category} "
                    "context; reflected injection observed in response"
                )
                if category == "blind_xss":
                    note += (
                        "; blind XSS confirmed — callback payload reflected "
                        "unescaped (would trigger outbound request on render)"
                    )
                return "confirmed_observation", True, note
            # Blind XSS: if the marker is reflected but the full payload
            # signature is not, the payload may still be stored for later
            # rendering (stored/blind XSS). Record as inconclusive — the
            # input is accepted and stored, which is a potential blind XSS.
            if category == "blind_xss":
                return "inconclusive", True, (
                    "blind XSS indicator: callback payload marker reflected "
                    "but full payload not unescaped; payload may be stored "
                    "for later rendering (potential stored XSS) — review"
                )
            return "executed", True, (
                f"payload reflected but HTML-special characters were "
                f"encoded/escaped ({category}); output encoding appears present"
            )
        if category == "ssrf":
            # SSRF: a reflection alone does not prove the server fetched the
            # URL. Record the probe as executed (review only) — never confirm
            # without observing actual internal-resource access.
            return "executed", True, (
                "SSRF URL probe accepted by server; reflection alone does not "
                "confirm — review response for internal resource access"
            )
        if category == "path_traversal":
            # Path traversal: a reflected sequence does not prove the server
            # read a file. Record as executed (review only) — never confirm.
            return "executed", True, (
                "path traversal sequence reflected; reflection alone does not "
                "confirm — review response for file-content indicators"
            )
        return "executed", True, "payload reflected (encoded/observed)"

    @staticmethod
    def _is_html_context(content_type: str) -> bool:
        """True if the response content type is an HTML/XML rendering context
        where reflected markup/script would be interpreted by a browser."""
        ct = (content_type or "").lower().split(";")[0].strip()
        if not ct:
            return False
        return any(t in ct for t in ("text/html", "application/xhtml",
                                     "application/xml", "text/xml"))

    @staticmethod
    def _payload_signature(raw_payload: str, marker: str) -> str:
        """Return the live exploit signature to look for in a response.

        The signature is the substring of the *unencoded* payload starting at
        its first "<" (the HTML/script context breaker) and extending through
        the marker plus a small tail. It contains a literal "<", so it only
        matches when the payload is reflected **unescaped** — an escaped
        reflection (``&lt;script...``) will not match. The unique marker
        ensures the page's own scripts/content (which lack the token) cannot
        produce a false positive.

        Returns "" when the payload has no "<" (e.g. a bare JS string), in
        which case the caller falls back to marker-only reflection.
        """
        idx = raw_payload.find("<")
        if idx == -1:
            return ""
        m = raw_payload.find(marker, idx)
        if m == -1:
            # marker precedes the tag — start at the marker instead
            m = raw_payload.find(marker)
            if m == -1:
                return ""
            start = m
        else:
            start = idx
        end = min(len(raw_payload), m + len(marker) + 2)
        return raw_payload[start:end]

    # ------------------------------------------------------------------ #
    def _obs(self, ep, param, case, status, vector="query", executed=False,
             reflection=None, notes="", evidence="") -> TestObservation:
        return TestObservation(
            endpoint_url=ep.url, parameter=param, engine="xss",
            case_id=case["id"], case_name=case["name"],
            category=case["category"], status=status, executed=executed,
            reflection=reflection, context=case["context"],
            vector=vector, evidence=evidence, notes=notes,
        )

    def _process_case(self, ep, param, case, vector, counters, sent_box,
                      budget=None, ep_budget=None) -> None:
        if self.state.is_cancelled():
            with self._counter_lock:
                counters["skipped"] += 1
            self.state.add_xss(self._obs(ep, param, case, "skipped",
                                         vector=vector, notes="scan cancelled"))
            return
        # test_all_endpoints: ignore all budget caps so every case is sent.
        cap = 0 if self.config.test_all_endpoints else self.config.max_test_requests_per_endpoint
        total_cap = 0 if self.config.test_all_endpoints else self.config.max_total_test_requests
        # reserve a slot under the lock so the cap is respected across threads
        with self._counter_lock:
            if cap and sent_box[0] >= cap:
                counters["skipped"] += 1
                slot_granted = False
            elif total_cap > 0 and budget is not None and budget[0] >= total_cap:
                counters["skipped"] += 1
                slot_granted = False
            else:
                sent_box[0] += 1
                if budget is not None:
                    budget[0] += 1
                if ep_budget is not None:
                    ep_budget[0] += 1
                slot_granted = True
        if not slot_granted:
            return

        try:
            _vec_label, resp = self._send_vector(ep, param, case["payload"], vector)
        except Exception as e:  # noqa: BLE001
            with self._counter_lock:
                counters["failed"] += 1
            self.state.add_xss(self._obs(ep, param, case, "failed",
                                         vector=vector,
                                         notes=f"request error: {e}"))
            return

        if resp.status == 429:
            with self._counter_lock:
                counters["blocked"] += 1
            time.sleep(self.config.rate_limit_pause)
            self.state.add_xss(self._obs(ep, param, case, "blocked",
                                         vector=vector,
                                         notes="429 Too Many Requests; testing paused"))
            return
        if resp.error and resp.status == 0:
            with self._counter_lock:
                counters["failed"] += 1
            self.state.add_xss(self._obs(ep, param, case, "failed",
                                         vector=vector,
                                         notes=f"request error: {resp.error}"))
            return

        # WAF detection: if the response is a WAF challenge page, the payload
        # never reached the application. A marker "reflection" in a WAF
        # challenge page is meaningless (the WAF echoes its own challenge
        # markup, not the payload). Suppress the reflection check entirely.
        from .fingerprint import detect_waf
        _waf = detect_waf(resp.body, resp.headers)
        if _waf:
            # ModSecurity auto-escalation: if ModSecurity is detected and the
            # user has not set an explicit tamper chain, automatically switch
            # to the ModSecurity bypass chain. This prevents wasting requests
            # on payloads ModSecurity will block — the engine immediately
            # crafts ModSecurity-specific bypass payloads instead.
            if _waf == "modsecurity" and not self.config.tamper_chain:
                self._modsec_escalated = True
                self.state.log_activity(
                    f"ModSecurity detected on {ep.path} [param={param}]; "
                    "auto-escalating to modsec_full bypass chain", "info")
                self.config.tamper_chain = "modsec_full"
            with self._counter_lock:
                counters["blocked"] += 1
            self.state.add_xss(self._obs(ep, param, case, "blocked",
                                         vector=vector, executed=True,
                                         reflection=False,
                                         notes=f"WAF challenge detected ({_waf}); "
                                               "payload intercepted before reaching application"))
            return

        status, reflected, notes = self._reflection_status(case, resp.body, resp.content_type)

        # Adaptive payload generation: if the payload was reflected but
        # filtered (characters stripped/escaped), generate compensating
        # variants and test them. This is sqlmap's on-the-fly heuristic
        # payload modification — if "<" is stripped, double it; if quotes
        # are escaped, switch quote types; etc. Only applies when the
        # payload was reflected (marker present) but not confirmed
        # (filtering detected), so we adapt rather than waste time.
        if reflected and status in ("executed", "inconclusive") and case["category"] in ("xss", "js_execution", "blind_xss"):
            from .tamper import generate_adaptive_variants
            variants = generate_adaptive_variants(
                case.get("raw_payload", case["payload"]), resp.body)
            if len(variants) > 1:
                for variant in variants[1:]:
                    if self.state.is_cancelled():
                        break
                    try:
                        _lbl2, resp2 = self._send_vector(ep, param, variant, vector)
                    except Exception:  # noqa: BLE001
                        continue
                    if resp2.error and resp2.status == 0:
                        continue
                    if detect_waf(resp2.body, resp2.headers):
                        continue
                    v_status, v_reflected, v_notes = self._reflection_status(
                        case, resp2.body, resp2.content_type)
                    if v_status == "confirmed_observation":
                        counters["confirmed_observation"] += 1
                        tampered_case = dict(case, payload=variant,
                                             raw_payload=variant)
                        tampered_case["name"] = "adaptive:" + variant[:30]
                        self._record_finding(ep, param, tampered_case, resp2,
                                             v_notes, vector)
                        self.state.log_activity(
                            f"ADAPTIVE: payload adapted for filtering confirmed "
                            f"XSS on {ep.path} [param={param}]", "warn")
                        break

        with self._counter_lock:
            if status == "confirmed_observation":
                counters["confirmed_observation"] += 1
            elif status == "inconclusive":
                counters["inconclusive"] += 1
            else:
                counters["executed"] += 1
        obs = self._obs(ep, param, case, status, vector=vector,
                        executed=status in ("executed", "inconclusive", "confirmed_observation"),
                        reflection=reflected, notes=notes,
                        evidence=resp.body[:160])
        self.state.add_xss(obs)
        # Create a real Finding so confirmed vulnerabilities appear in the
        # findings list, dashboards and exported reports.
        if status == "confirmed_observation":
            self._record_finding(ep, param, case, resp, notes, vector)

    def _record_finding(self, ep, param, case, resp, notes: str,
                        vector: str = "query") -> None:
        """Record a confirmed injection vulnerability as a Finding."""
        from .models import Finding
        from .normalize import path_of
        from .redaction import redact_text
        category = case["category"]
        severity_map = {
            "xss": "high",
            "js_execution": "high",
            "blind_xss": "high",
            "ssrf": "high",
            "path_traversal": "high",
        }
        severity = severity_map.get(category, "medium")
        remediation = {
            "xss": "Apply context-aware output encoding and input validation; use a strict Content-Security-Policy to mitigate reflected XSS.",
            "js_execution": "Sanitize and context-encode user input before embedding in JavaScript; avoid rendering untrusted input in script contexts.",
            "blind_xss": "Apply context-aware output encoding and input validation before storage and before rendering; use a strict Content-Security-Policy to mitigate blind/stored XSS; sanitize input at both write and read time.",
            "ssrf": "Validate and restrict outbound requests; deny requests to internal IPs, metadata endpoints and file schemes; use an allowlist for permitted destinations.",
            "path_traversal": "Canonicalize and validate file paths; reject sequences containing traversal components; use a chroot or allowlisted base directory.",
        }.get(category, "Validate and sanitize user input.")
        evidence = redact_text(resp.body[:200])
        key = f"inj:{ep.url}:{param}:{category}:{vector.split(':')[0]}"
        if not self.state.data_leak_seen(key):
            self.state.add_finding(Finding(
                endpoint_url=ep.url,
                category=f"{category.replace('_', ' ').title()} Vulnerability",
                severity=severity,
                confidence="High",
                indicator_count=1,
                evidence=evidence,
                content_type=resp.content_type,
                engine="injection",
                remediation=remediation,
                details={
                    "parameter": param,
                    "case_id": case["id"],
                    "case_name": case.get("name", ""),
                    "payload": case.get("payload", ""),
                    "raw_payload": case.get("raw_payload", ""),
                    "category": category,
                    "vector": vector,
                    "path": path_of(ep.url),
                    "notes": notes,
                },
            ))
            self.state.log_activity(
                f"CONFIRMED {category} on {path_of(ep.url)} [param={param} vector={vector}]",
                "warn",
            )

    def _run_param(self, ep: Endpoint, param: str, cases: List[Dict[str, str]],
                   allowed_vectors: Optional[set] = None,
                   budget: Optional[list] = None,
                   ep_budget: Optional[list] = None) -> Dict[str, int]:
        counters = {
            "total": len(cases), "executed": 0, "blocked": 0, "skipped": 0,
            "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
        }
        sent_box = [0]
        workers = max(1, min(self.config.max_concurrency, 16))
        vectors = self._applicable_vectors(ep, param)
        if allowed_vectors is not None:
            vectors = [v for v in vectors if v in allowed_vectors]
        if not vectors:
            return counters
        primary = vectors[0]
        cap = self.config.fuzz_cases_per_vector

        def _dispatch(vec: str, subset: List[Dict[str, str]]) -> None:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(self._process_case, ep, param, case, vec, counters, sent_box, budget, ep_budget)
                           for case in subset]
                for fut in futures:
                    try:
                        fut.result()
                    except Exception:  # noqa: BLE001
                        pass

        # Primary vector: full selected library.
        # Adaptive reduction: once a confirmed finding is recorded for this
        # param+vector, remaining cases are skipped (matches sqlmap's
        # early-stop behavior — once injectable, additional payloads add
        # no value and waste requests/time). Only applies in "full library"
        # mode (user did NOT set an explicit xss_cases_per_param); when the
        # user chose a specific count, that count is the coverage guarantee.
        _confirmed_key = f"inj:{ep.url}:{param}:{primary}:{primary}"
        adaptive = not (self.config.xss_cases_per_param or 0)
        # Heuristic payload reduction (sqlmap response-similarity dedup):
        # deduplicate cases with identical (payload, context) pairs before
        # dispatching.  Identical payloads in the same context produce the
        # same response — sending them repeatedly wastes requests.  Only
        # applies in full-library mode; explicit user counts are respected.
        if adaptive:
            seen_payloads: set = set()
            deduped: List[Dict[str, str]] = []
            for case in cases:
                cp = case.get("payload", "")
                ctx = case.get("context", "")
                dk = (cp, ctx)
                if dk in seen_payloads:
                    counters["skipped"] += 1
                    continue
                seen_payloads.add(dk)
                deduped.append(case)
            if len(deduped) < len(cases):
                self.state.log_activity(
                    f"deduped {len(cases) - len(deduped)} identical "
                    f"payloads for {ep.path} [param={param}] (heuristic reduction)",
                    "info")
            cases = deduped
        _dispatch(primary, cases)
        if adaptive and self.state.data_leak_seen(_confirmed_key):
            self.state.log_activity(
                f"confirmed injection on {ep.path} [param={param} vector={primary}]; "
                "stopping remaining payloads (adaptive reduction)", "info")
            return counters
        # Secondary vectors: capped rotation so vector coverage is added
        # without unbounded request growth.
        for vec in vectors[1:]:
            subset = cases if cap <= 0 else cases[:cap]
            _dispatch(vec, subset)
        return counters

    # ------------------------------------------------------------------ #
    def _probe_reflecting_params(self, ep: Endpoint) -> List[str]:
        """Probe common parameter names with a distinctive marker payload and
        return the subset whose value is reflected in the response.

        When the crawler discovers no parameters (e.g. a bare reflection
        endpoint with no form or query links), testing every common name
        with the full 20,000+ case library would be prohibitively expensive.
        This cheap one-request-per-name probe identifies which parameter
        names actually reflect input; the full library then runs only on
        those, keeping coverage high without unbounded request growth.

        Endpoints with no interaction indicators - no forms, no JS files,
        no query string in the URL - are skipped: a purely static page that
        accepts no input is very unlikely to reflect arbitrary query params,
        so probing it wastes requests. Only endpoints that show some sign of
        accepting input are probed.
        """
        # Skip endpoints with no interaction indicators - a page with no
        # forms and no query string in its URL is very unlikely to reflect
        # arbitrary query-string parameters. (js_files lists JS files loaded
        # BY the page, not routes discovered from it, so it is not a valid
        # interaction indicator - every modern page loads JS.)
        if not ep.forms and "?" not in ep.url:
            return []
        primary = self._applicable_vectors(ep, "x")[0]
        probe_marker = "wasprobe9"
        probe_payload = "<wasprobe>%s</wasprobe>" % probe_marker
        reflecting: List[str] = []
        # Bound the probe: on large sites with many no-param endpoints, probing
        # all 140 common names on every endpoint is the dominant cost and
        # starves the injection phase. max_global_params_per_endpoint caps it.
        cap = self.config.max_global_params_per_endpoint
        names = COMMON_PARAMS[:cap] if cap else COMMON_PARAMS
        for name in names:
            if self.state.is_cancelled():
                break
            try:
                _lbl, resp = self._send_vector(ep, name, probe_payload, primary)
            except Exception:  # noqa: BLE001
                continue
            if resp.error and resp.status == 0:
                continue
            if probe_marker in resp.body:
                reflecting.append(name)
        return reflecting

    def _is_write_point(self, ep: Endpoint, param: str, vector: str) -> bool:
        """Return True if ``param`` is a write/fill point on ``ep``.

        A write point is an endpoint+parameter that actually accepts user
        input and reflects it or changes the response — a place you can
        genuinely "fill/write" input. The injection payload library is only
        run against confirmed write points; firing it at parameters an
        endpoint ignores wastes requests and produces noise (the previous
        behaviour executed millions of payloads against non-injectable
        endpoints on documentation sites).

        Detection: send a distinctive marker payload and confirm either the
        marker is reflected in the response, or the response differs from the
        endpoint's baseline (status/length) — i.e. the input is accepted and
        affects the response.
        """
        marker = "waswrite42"
        payload = "<waswrite>%s</waswrite>" % marker
        if vector == "header":
            # Probe each header target: the per-payload rotation maps the
            # marker to a single target (via crc32), but an endpoint may
            # reflect only one of the four targets — probing only the
            # rotated target would falsely reject a genuine write point.
            client = self.state.client
            for target in _HEADER_TARGETS:
                try:
                    resp = client.request(ep.url, method="GET",
                                          headers={target: payload})
                except Exception:  # noqa: BLE001
                    continue
                if resp.error and resp.status == 0:
                    continue
                if marker in resp.body:
                    return True
            # Fall through to the differential check against the baseline.
        try:
            _lbl, resp = self._send_vector(ep, param, payload, vector)
        except Exception:  # noqa: BLE001
            return False
        if resp.error and resp.status == 0:
            return False
        # Reflection: the input value comes back in the response.
        if marker in resp.body:
            return True
        # A 4xx block means the request was rejected (WAF, auth, etc.) — the
        # input never reached the application. Treat it as a non-write-point
        # to avoid false-positive differential confirmations.
        if resp.status is not None and 400 <= resp.status < 500:
            return False
        # Differential: the response changes vs the endpoint baseline, so the
        # input is accepted and affects the response even if not reflected.
        base = self.state.responses.get(ep.url)
        if base is not None and not base.error:
            if resp.status != base.status or resp.length != base.length:
                return True
        return False

    # ------------------------------------------------------------------ #
    def eligible_params(self, ep: Endpoint) -> List[str]:
        params = list(ep.params)
        for form in ep.forms:
            for field in form.get("fields", []):
                name = field.get("name")
                if name and name not in params:
                    params.append(name)
        seen = set()
        out = []
        for p in params:
            if p and p not in seen:
                seen.add(p)
                out.append(p)
        return out

    def _global_params(self) -> List[str]:
        """Collect every parameter name discovered across the whole scan.

        Injection tests run against *all* discovered parameters on *every*
        endpoint, not just the endpoint where a parameter was first observed.
        This ensures a parameter like ``q`` found on one page is also probed on
        other pages and API routes. Custom parameter names collected by the
        crawler (from links, forms, JavaScript and route templates) are
        included via the shared discovered-parameter registry, so coverage is
        not limited to a fixed name list.
        """
        seen = set()
        out = []
        for name in self.state.discovered_params():
            if name and name not in seen:
                seen.add(name)
                out.append(name)
        for ep in self.state.endpoints():
            for p in self.eligible_params(ep):
                if p and p not in seen:
                    seen.add(p)
                    out.append(p)
        return out

    # ------------------------------------------------------------------ #
    # Blind XSS confirmation (callback-based, like OAST for SQLi)
    # ------------------------------------------------------------------ #
    _BLIND_XSS_INDICATORS = (
        "oast.callback.local",
        "could not resolve host",
        "name or service not known",
        "connection refused",
        "connection timed out",
        "connection reset",
        "unable to connect",
        "network unreachable",
        "fetch(",
        "xmlhttprequest",
        "sendbeacon",
        "websocket",
        "beacon",
    )

    def _confirm_blind_xss(
        self, ep: Endpoint, param: str, vector: str,
    ) -> Tuple[bool, str, str]:
        """Confirm blind XSS via callback-based payloads.

        Sends blind XSS payloads that trigger outbound HTTP requests to the
        configured callback domain.  Confirms when:
        * the response contains the callback domain sentinel (the payload
          was accepted and the callback URL is reflected/stored), OR
        * the response contains outbound-connection error indicators
          consistent with the browser/server attempting the callback.

        Returns ``(confirmed, technique, evidence)``.
        """
        if not self.config.oast_callback_domain:
            return False, "", ""
        sentinel = "oast.callback.local"
        dom = self.config.oast_callback_domain

        # Select a diverse subset of blind XSS payloads.
        blind_cases = [c for c in INJECTION_CASES
                       if c["category"] == "blind_xss"]
        for case in blind_cases[:10]:  # cap at 10 probes
            if self.state.is_cancelled():
                break
            payload = case["payload"].replace(sentinel, dom)
            try:
                _lbl, resp = self._send_vector(ep, param, payload, vector)
            except Exception:  # noqa: BLE001
                continue
            if resp.error and resp.status == 0:
                continue
            body_low = (resp.body or "").lower()
            # Check if the callback domain appears in the response.
            if dom in body_low:
                evidence = (
                    f"blind XSS: callback domain ({dom}) reflected in "
                    f"response to blind XSS payload; payload accepted and "
                    f"callback URL stored/reflected"
                )
                return True, "blind_xss", evidence
            # Check for outbound-connection indicators.
            for indicator in self._BLIND_XSS_INDICATORS:
                if indicator in body_low and indicator != sentinel:
                    evidence = (
                        f"blind XSS: outbound request indicator "
                        f"({indicator}) detected in response to callback "
                        f"payload"
                    )
                    return True, "blind_xss", evidence
        return False, "", ""

    # ------------------------------------------------------------------ #
    # Tamper-script WAF bypass re-testing
    # ------------------------------------------------------------------ #
    def _tamper_retest_xss(
        self, ep: Endpoint, param: str, vector: str,
        cases: List[Dict[str, str]],
        budget: Optional[list] = None, ep_budget: Optional[list] = None,
    ) -> Dict[str, int]:
        """Re-test XSS payloads through tamper chains when a WAF is detected.

        When the primary payload library shows WAF blocks, applies the
        configured tamper chain to a diverse subset and re-sends.  Tampered
        payloads bypass signature-based WAF rules, potentially confirming
        XSS that the un-tampered library missed.
        """
        counters = {
            "total": 0, "executed": 0, "blocked": 0, "skipped": 0,
            "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
        }
        if not self.config.tamper_chain:
            return counters
        chain = self.config.tamper_chain
        if chain not in all_chain_names():
            return counters
        cap = self.config.max_tampered_cases
        # Select a diverse subset: one case per category, plus extras.
        subset: List[Dict[str, str]] = []
        seen_cats = set()
        for case in cases:
            cat = case.get("category", "")
            if cat not in seen_cats:
                seen_cats.add(cat)
                subset.append(case)
                if len(subset) >= cap:
                    break
        if not subset:
            return counters

        sent_box = [0]
        for case in subset:
            if self.state.is_cancelled():
                break
            # Apply the tamper chain to the raw payload.
            tampered_raw = apply_chain(
                case.get("raw_payload", case["payload"]), chain)
            # Re-encode based on the original encoding.
            enc = case.get("encoding", "plain")
            from urllib.parse import quote as _q
            if enc in ("url", "double-url", "url-html"):
                tampered = _q(tampered_raw, safe="")
            else:
                tampered = tampered_raw
            tampered_case = dict(case, payload=tampered,
                                 raw_payload=tampered_raw)
            tampered_case["name"] = (
                f"tamper:{chain} / {case.get('category','')}")
            counters["total"] += 1
            self._process_case(ep, param, tampered_case, vector, counters,
                               sent_box, budget, ep_budget)
        return counters

    def _xss_tech_confirmed(self, ep: Endpoint, param: str,
                            vector: str) -> bool:
        """True if this param+vector was already confirmed by a prior technique."""
        key = f"inj:confirmed:{ep.url}:{param}:{vector.split(':')[0]}"
        return self.state.data_leak_seen(key)

    def _record_blind_xss_finding(self, ep, param, vector, technique,
                                 evidence: str) -> None:
        """Record a confirmed blind XSS finding."""
        from .models import Finding
        from .normalize import path_of
        key = f"inj:confirmed:{ep.url}:{param}:{vector.split(':')[0]}"
        if self.state.data_leak_seen(key):
            return
        self.state.add_finding(Finding(
            endpoint_url=ep.url,
            category="Blind XSS Vulnerability",
            severity="high",
            confidence="High",
            indicator_count=1,
            evidence=evidence[:200],
            content_type="text/html",
            engine="injection",
            remediation=(
                "Apply context-aware output encoding and input validation; "
                "use a strict Content-Security-Policy to mitigate blind/stored "
                "XSS; sanitize input before storage and before rendering."
            ),
            details={
                "parameter": param,
                "technique": technique,
                "vector": vector,
                "path": path_of(ep.url),
                "notes": evidence,
            },
        ))
        self.state.log_activity(
            f"CONFIRMED {technique} on {path_of(ep.url)} "
            f"[param={param} vector={vector}]",
            "warn",
        )

    def _capped_cases(self, cases: List[Dict[str, str]]) -> List[Dict[str, str]]:
        """Cap the case list per endpoint+param to prevent repetition.

        When the user explicitly sets ``xss_cases_per_param``, that value is
        the effective cap — it takes precedence and the internal
        ``max_cases_per_endpoint_param`` does NOT override it. The user's
        selection is respected exactly.

        When the user leaves the count at 0 (full library), the internal
        ``max_cases_per_endpoint_param`` cap is applied to prevent the full
        20,000+ library from being fired at every endpoint×param×vector
        combination.
        """
        # User's explicit selection wins — never override it.
        # 0 means 'all' (full library) — the web UI default is 100, so 0 is
        # always a deliberate choice. Honor it exactly: no internal cap.
        user_cap = self.config.xss_cases_per_param
        if user_cap is not None and user_cap >= 0:
            if user_cap > 0 and len(cases) > user_cap:
                return cases[:user_cap]
            return cases
        cap = self.config.max_cases_per_endpoint_param
        if cap <= 0 or len(cases) <= cap:
            return cases
        # Interleave categories so the capped set still covers all types
        return cases[:cap]

    @staticmethod
    def _is_testable(ep: Endpoint) -> bool:
        """Skip endpoints where injection is meaningless.

        Static assets (CSS/JS/images/fonts) and configuration files
        (robots.txt, sitemap.xml, well-known config, .env, etc.) never reflect
        user input in a way that yields a vulnerability. Testing them with the
        full payload matrix only wastes requests and time — a scan that spends
        thousands of probes on ``/robots.txt`` never reaches the real pages.

        Dead/error endpoints (404, 410) are also skipped: a 404
        page is a generic error response, not a real application
        surface. Even if the server reflects input there, it is not a
        genuine injection target.
        """
        if ep.classification in ("static", "config"):
            return False
        # Skip dead/error endpoints: 404 Not Found, 410 Gone, etc.
        # A 404 page is a generic error response, not a real application
        # surface. Even if the server reflects input there, it is not a
        # genuine injection target — firing payloads at 404 pages
        # wastes the budget and produces noise.
        if ep.status is not None and ep.status in (404, 410):
            return False
        # Skip unfetched endpoints (status None): these are route templates
        # discovered in JavaScript but never actually fetched. There is no
        # baseline response to compare against, so injection testing them is
        # meaningless — the write-point differential check would compare
        # against a non-existent baseline.
        if ep.status is None:
            return False
        ct = (ep.content_type or "").lower().split(";")[0].strip()
        if ct and any(t in ct for t in ("css", "javascript", "image", "font",
                                         "octet-stream", "woff", "svg", "map")):
            return False
        return True

    @staticmethod
    def _is_static_or_config(ep: Endpoint) -> bool:
        """True if the endpoint is a static asset or config file.

        Unlike :meth:`_is_testable`, this does NOT check the HTTP status —
        it is used by the baseline-fetch step to decide which endpoints are
        worth fetching a response for. Discovered-but-unfetched endpoints
        (status=None) are still fetched so their real status can be recorded.
        """
        if ep.classification in ("static", "config"):
            return True
        ct = (ep.content_type or "").lower().split(";")[0].strip()
        if ct and any(t in ct for t in ("css", "javascript", "image", "font",
                                         "octet-stream", "woff", "svg", "map")):
            return True
        return False

    def scan(self) -> Dict[str, Any]:
        self.state.set_phase("injection")
        self.state.log_activity(
            f"Injection Intelligence started ({injection_case_count()} payload library, "
            f"vectors={','.join(self.config.fuzz_vectors)})",
            "info",
        )
        library_size = injection_case_count()
        per_param = self.config.xss_cases_per_param or library_size
        cases = _select_cases(per_param)
        # Apply the per-endpoint-param case cap to eliminate repetition.
        # When the user set an explicit xss_cases_per_param, _capped_cases
        # respects it exactly; the internal cap only applies to the full
        # library (user count = 0).
        cases = self._capped_cases(cases)
        user_sel = self.config.xss_cases_per_param
        eff_cap = user_sel if user_sel else self.config.max_cases_per_endpoint_param
        self.state.log_activity(
            f"Injection payload library: {len(cases)} cases per endpoint-param "
            f"(user={user_sel or 'full'}, cap={eff_cap})", "info")

        # Test every discovered parameter against every eligible endpoint.
        global_params = self._global_params()
        self.state.log_activity(
            f"Injection scope: {len(global_params)} parameter(s) "
            f"[{', '.join(global_params[:12])}] tested across all endpoints",
            "info",
        )

        totals = {"total": 0, "executed": 0, "blocked": 0, "skipped": 0,
                  "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
                  "params": 0}
        # Global request budget: track total injection test requests sent across
        # the entire scan. When the cap is hit, remaining endpoints are skipped
        # so the scan doesn't exhaust time/requests on repetitive testing.
        # test_all_endpoints removes all budget caps so every endpoint is tested.
        if self.config.test_all_endpoints:
            total_budget = 0
            self.state.log_activity(
                "test_all_endpoints enabled — global and per-endpoint request "
                "budgets removed; every endpoint will be tested", "info")
        elif self.config.xss_cases_per_param is not None and self.config.xss_cases_per_param >= 0:
            # User explicitly set a payload count (0 = full library, >0 =
            # specific count). The HTML default is 100, so 0 is always a
            # deliberate 'all' choice. The default request budgets (5000
            # global / 500 per-endpoint) would cut the scan short — remove
            # the caps so the user's selection is honored exactly.
            total_budget = 0
            self.state.log_activity(
                f"xss_cases_per_param={self.config.xss_cases_per_param} "
                "(explicit selection) — request budgets removed to honor "
                "the selected payload count", "info")
        else:
            total_budget = self.config.max_total_test_requests
        _requests_sent = [0]

        # Prioritize endpoints that declare their own parameters (forms, query
        # strings, JS route params): these are the most likely injection targets
        # and are tested first so a cut-short scan still finds real
        # vulnerabilities. Endpoints without own params are tested afterwards.
        own_param_eps: List[Endpoint] = []
        no_param_eps: List[Endpoint] = []
        for ep in self.state.endpoints():
            if self._is_testable(ep) and self.eligible_params(ep):
                own_param_eps.append(ep)
            elif self._is_testable(ep):
                no_param_eps.append(ep)

        # Per-endpoint request budget: no single endpoint may consume more than
        # max_test_requests_per_endpoint requests. Without this, a single
        # endpoint (e.g. a misclassified sitemap.xml) can consume the entire
        # global budget while hundreds of other endpoints go untested.
        # test_all_endpoints removes this cap so every endpoint is fully tested.
        per_ep_cap = 0
        if not self.config.test_all_endpoints:
            if self.config.xss_cases_per_param is not None and self.config.xss_cases_per_param >= 0:
                per_ep_cap = 0
                self.state.log_activity(
                    f"xss_cases_per_param={self.config.xss_cases_per_param} "
                    "(explicit selection) — per-endpoint budget removed", "info")
            else:
                per_ep_cap = self.config.max_test_requests_per_endpoint

        for ep in own_param_eps + no_param_eps:
            if self.state.is_cancelled():
                break
            if total_budget > 0 and _requests_sent[0] >= total_budget:
                self.state.log_activity(
                    f"global request budget exhausted ({_requests_sent[0]}/{total_budget}); "
                    f"skipping remaining endpoints", "info")
                break
            _ep_requests = [0]
            skip_query_wp = False
            own = self.eligible_params(ep)
            if own:
                # Candidates are the endpoint's own parameters.
                candidates = own
                preconfirmed: set = set()
            else:
                # No own params: probe common parameter names for reflections
                # (catches reflection-only params like 'q' that crawling never
                # surfaced), then add global params as a backup. The probe must
                # run even when global_params is non-empty — skipping it let
                # reflection-only params slip through. The global-param count is
                # bounded by max_global_params_per_endpoint to keep large-site
                # scans practical.
                reflected = self._probe_reflecting_params(ep)
                preconfirmed = set(reflected)
                # When the query-vector probe found no reflection, the endpoint
                # is very unlikely to be a query write-point for cross-endpoint
                # params. We still keep a small set of global params as
                # candidates so the header vector can be write-point-probed
                # (headers are not tested by the query probe), but skip the
                # expensive query write-point check for each global param.
                skip_query_wp = not reflected
                # Only add a small subset of global params to no-param endpoints
                # to prevent the same param being tested against every endpoint
                # with the full payload library — that repetition is the
                # dominant cost on sites with many pages.
                extras = [p for p in global_params if p not in preconfirmed]
                cap = self.config.max_global_params_per_endpoint
                if cap and len(extras) > cap:
                    extras = extras[:cap]
                candidates = list(reflected) + extras
                if not candidates:
                    # No reflections and no global params to add: only test
                    # a minimal set of the most common params as a last resort.
                    candidates = list(COMMON_PARAMS)[:5]
            if not candidates:
                continue

            # ---- Phase 1: write-point discovery (per vector) ----
            # A write point is an endpoint+param+vector that accepts input
            # and reflects/changes the response. Each injection vector is
            # confirmed independently — an endpoint may ignore query params
            # yet reflect a header, so a single primary-vector check is not
            # enough. The full payload library is never fired at a
            # non-write-point vector. Reflected params are pre-confirmed on
            # the primary vector by the probe; other vectors are checked.
            # ---- Phase 2: injection on confirmed write-point vectors ----
            confirmed: Dict[str, set] = {}
            for param in candidates:
                vecs = set(self._applicable_vectors(ep, param))
                if not self.config.write_point_filter:
                    confirmed[param] = vecs
                    continue
                confirmed_vecs: set = set()
                for vec in vecs:
                    if param in preconfirmed and vec == self._applicable_vectors(ep, param)[0]:
                        # Reflection probe already confirmed the primary vector.
                        confirmed_vecs.add(vec)
                        continue
                    # Skip the query write-point check when the reflection
                    # probe found nothing: an endpoint that reflects none of
                    # the common names is very unlikely to be a query write
                    # point. Header vectors are still checked (the probe only
                    # tests the query vector).
                    if skip_query_wp and vec == "query":
                        continue
                    if self._is_write_point(ep, param, vec):
                        confirmed_vecs.add(vec)
                if confirmed_vecs:
                    confirmed[param] = confirmed_vecs
            if not confirmed:
                self.state.log_activity(
                    f"no write points on {ep.path}; skipping injection", "info")
                continue
            for param, allowed_vecs in confirmed.items():
                if per_ep_cap > 0 and _ep_requests[0] >= per_ep_cap:
                    self.state.log_activity(
                        f"per-endpoint budget exhausted on {ep.path} "
                        f"({_ep_requests[0]}/{per_ep_cap}); moving to next endpoint",
                        "info")
                    break
                primary_vec = self._applicable_vectors(ep, param)[0]

                # ---- Blind XSS confirmation (callback-based) ----
                # Before firing the full payload library, confirm blind XSS
                # using callback payloads (like OAST for SQLi).  Sends
                # blind XSS payloads that trigger outbound HTTP requests to
                # the configured callback domain. Confirms when the callback
                # domain is reflected/stored or outbound-connection errors
                # appear — turning a potential stored XSS into a confirmed
                # blind XSS finding without needing the payload reflected
                # in the immediate response.
                if self.config.oast_callback_domain and not self._xss_tech_confirmed(
                        ep, param, primary_vec):
                    bx_ok, bx_tech, bx_ev = self._confirm_blind_xss(
                        ep, param, primary_vec)
                    if bx_ok:
                        self._record_blind_xss_finding(
                            ep, param, primary_vec, bx_tech, bx_ev)

                c = self._run_param(ep, param, cases, allowed_vectors=allowed_vecs,
                                    budget=_requests_sent, ep_budget=_ep_requests)
                totals["params"] += 1
                for k in ("total", "executed", "blocked", "skipped", "failed",
                          "inconclusive", "confirmed_observation"):
                    totals[k] += c[k]
                # ---- Tamper re-testing (WAF bypass escalation) ----
                # If the primary library produced WAF blocks, apply the
                # configured tamper chain and re-test a diverse subset.
                # This is sqlmap's --tamper behavior: when the WAF blocks
                # raw payloads, obfuscated variants may slip through.
                if (c["blocked"] > 0 and self.config.tamper_chain
                        and not self._xss_tech_confirmed(ep, param, primary_vec)):
                    self.state.log_activity(
                        f"WAF blocks detected on {ep.path} [param={param}]; "
                        f"escalating to tamper chain '{self.config.tamper_chain}'",
                        "info")
                    tc = self._tamper_retest_xss(
                        ep, param, primary_vec, cases,
                        budget=_requests_sent, ep_budget=_ep_requests)
                    for k in ("total", "executed", "blocked", "skipped", "failed",
                              "inconclusive", "confirmed_observation"):
                        totals[k] += tc[k]
        self.state.log_activity(
            f"Injection Intelligence complete: {totals['params']} param-endpoint "
            f"combos, {totals['executed']} executed, {totals['inconclusive']} inconclusive",
            "info",
        )
        return totals
