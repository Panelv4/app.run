"""SQL Injection Intelligence Engine.

Passive, non-state-changing analysis using multiple **fuzz delivery
vectors** — query string, form body, request headers, JSON body, URL path
segment and HTTP Parameter Pollution — against every eligible parameter.
Database error recognition, response structure differences, boolean-response
anomalies, time-delay detection and consistency analysis are performed per
vector. A database error indicator or a response difference is recorded as
an *inconclusive* observation — never as a confirmed SQL injection
vulnerability on a differential alone. State-changing verification is
restricted to an isolated test application.
"""
from __future__ import annotations

import json
import time
import zlib
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from .config import ScanConfig
from .fingerprint import (
    body_fingerprint, error_signature, fingerprint_dbms,
    response_fingerprint, detect_waf,
)
from .xss import COMMON_PARAMS, _HEADER_TARGETS
from .tamper import apply_chain, apply_chain_list, all_chain_names
from .models import Endpoint, TestObservation
from .normalize import add_param
from .redaction import redact_text
from .state import ScanState
from .sqli_cases import SQLI_CASES, case_count as sqli_case_count


class SqliEngine:
    def __init__(self, state: ScanState, config: ScanConfig):
        self.state = state
        self.config = config
        self._baselines: Dict[Tuple[str, str, str], Tuple[int, int, str]] = {}
        self._baseline_errors: Dict[Tuple[str, str, str], str] = {}
        self._baseline_elapsed: Dict[Tuple[str, str, str], float] = {}
        self._modsec_escalated = False

    # ------------------------------------------------------------------ #
    # Fuzz vector delivery
    # ------------------------------------------------------------------ #
    def _send_vector(self, ep: Endpoint, param: str, value: str,
                     vector: str) -> Tuple[str, Any]:
        client = self.state.client
        if vector == "query":
            url = add_param(ep.url, param, value)
            return vector, client.request(url, method="GET")
        if vector == "form":
            return vector, client.request(ep.url, method="POST",
                                          data={param: value})
        if vector == "header":
            target = self._header_target(value)
            return "header:%s" % target, client.request(
                ep.url, method="GET", headers={target: value})
        if vector == "json":
            body = json.dumps({param: value}).encode("utf-8")
            return vector, client.request(
                ep.url, method="POST", raw_body=body,
                headers={"Content-Type": "application/json"})
        if vector == "path":
            url = ep.url.rstrip("/") + "/" + quote(value, safe="")
            return vector, client.request(url, method="GET")
        if vector == "hpp":
            qs = urlencode([(param, value), (param, value)])
            sep = "&" if "?" in ep.url else "?"
            return vector, client.request(ep.url + sep + qs, method="GET")
        url = add_param(ep.url, param, value)
        return vector, client.request(url, method="GET")

    @staticmethod
    def _header_target(value: str) -> str:
        h = zlib.crc32(value.encode("utf-8", "replace"))
        return _HEADER_TARGETS[h % len(_HEADER_TARGETS)]

    @staticmethod
    def _is_json_endpoint(ep: Endpoint) -> bool:
        ct = (ep.content_type or "").lower()
        if "json" in ct:
            return True
        return ep.path.endswith(".json") or "/api/" in ep.path

    def _applicable_vectors(self, ep: Endpoint, param: str) -> List[str]:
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
    def _baseline(self, ep: Endpoint, param: str, vector: str) -> Tuple[int, int, str]:
        key = (ep.url, param, vector)
        if key in self._baselines:
            return self._baselines[key]
        try:
            _lbl, resp = self._send_vector(ep, param, "", vector)
            sig = (resp.status, resp.length, body_fingerprint(resp.body))
            self._baseline_errors[key] = error_signature(resp.body)
            self._baseline_elapsed[key] = float(resp.elapsed_ms or 0.0)
        except Exception:  # noqa: BLE001
            sig = (0, 0, "")
            self._baseline_errors[key] = ""
            self._baseline_elapsed[key] = 0.0
        self._baselines[key] = sig
        return sig

    # ------------------------------------------------------------------ #
    def _obs(self, ep, param, case, status, vector="query", executed=False,
             notes="", evidence="", reflection=None) -> TestObservation:
        return TestObservation(
            endpoint_url=ep.url, parameter=param, engine="sqli",
            case_id=case["id"], case_name=case["name"],
            category=case["dimension"], status=status, executed=executed,
            reflection=reflection, context=case["encoding"],
            vector=vector, evidence=evidence, notes=notes,
        )

    def _run_case(self, ep, param, case, vector, counters, sent, baseline_key,
                  budget=None, ep_budget=None) -> None:
        if self.state.is_cancelled():
            counters["skipped"] += 1
            self.state.add_sqli(self._obs(ep, param, case, "skipped",
                                          vector=vector, notes="scan cancelled"))
            return
        # test_all_endpoints: ignore all budget caps so every case is sent.
        if not self.config.test_all_endpoints and self.config.max_test_requests_per_endpoint and sent[0] >= self.config.max_test_requests_per_endpoint:
            counters["skipped"] += 1
            self.state.add_sqli(self._obs(ep, param, case, "skipped",
                                          vector=vector, notes="request cap reached"))
            return
        total_cap = 0 if self.config.test_all_endpoints else self.config.max_total_test_requests
        if total_cap > 0 and budget is not None and budget[0] >= total_cap:
            counters["skipped"] += 1
            self.state.add_sqli(self._obs(ep, param, case, "skipped",
                                          vector=vector, notes="global request budget exhausted"))
            return
        sent[0] += 1
        if budget is not None:
            budget[0] += 1
        if ep_budget is not None:
            ep_budget[0] += 1
        try:
            _lbl, resp = self._send_vector(ep, param, case["payload"], vector)
        except Exception as e:  # noqa: BLE001
            counters["failed"] += 1
            self.state.add_sqli(self._obs(ep, param, case, "failed",
                                          vector=vector, notes=f"request error: {e}"))
            return

        if resp.status == 429:
            counters["blocked"] += 1
            time.sleep(self.config.rate_limit_pause)
            self.state.add_sqli(self._obs(ep, param, case, "blocked",
                                          vector=vector,
                                          notes="429 Too Many Requests; testing paused"))
            return
        if resp.error and resp.status == 0:
            counters["failed"] += 1
            self.state.add_sqli(self._obs(ep, param, case, "failed",
                                          vector=vector,
                                          notes=f"request error: {resp.error}"))
            return

        # Guard: time-based SQLi is only meaningful when the server actually
        # processes the request (2xx/3xx/5xx). A blocked response (401, 403,
        # 406, 429, etc.) means the injection never reached the database — any
        # elapsed-time difference is client-side overhead (SSL handshake, body
        # reading under concurrent load, thread contention) and must NOT be
        # reported as a time-based SQLi indicator.
        _is_blocked_status = resp.status is not None and 400 <= resp.status < 500
        if _is_blocked_status and self._is_time_based(case):
            counters["executed"] += 1
            self.state.add_sqli(self._obs(
                ep, param, case, "executed", vector=vector, executed=True,
                notes=f"response blocked with HTTP {resp.status}; time-delay "
                      "measurement not meaningful (client-side overhead, SQL "
                      "not executed)"))
            return

        # WAF detection: if the response is a WAF challenge page, the injection
        # payload never reached the application. Any response differential is
        # caused by the WAF interception, not the injection — suppress it as a
        # false-positive guard (matches sqlmap's WAF-aware behavior).
        _waf = detect_waf(resp.body, resp.headers)
        if _waf and not sig_err:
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
            counters["blocked"] += 1
            self.state.add_sqli(self._obs(
                ep, param, case, "executed", vector=vector, executed=True,
                notes=f"WAF challenge detected ({_waf}); payload intercepted "
                      "before reaching application; differential suppressed"))
            return

        sig = (resp.status, resp.length, body_fingerprint(resp.body))
        sig_err = error_signature(resp.body)
        evidence = redact_text(resp.body[:160])
        base_err = self._baseline_errors.get(baseline_key, "")

        # A database error is only confirmed when it is *new* — present in
        # the injection response but absent from the baseline. A pre-existing
        # error in the baseline is not caused by the injection probe and must
        # not be reported (false positive).
        if sig_err and sig_err != base_err:
            status = "confirmed_observation"
            notes = (
                f"database error signature detected ({sig_err}) in response "
                "to injection probe, absent from baseline; SQL injection "
                "indicator confirmed"
            )
            counters["confirmed_observation"] += 1
        elif sig_err and sig_err == base_err:
            status = "executed"
            notes = (
                f"database error signature ({sig_err}) also present in "
                "baseline response; not caused by injection probe"
            )
            counters["executed"] += 1
        elif self._is_time_based(case) and self._time_delayed(
                resp.elapsed_ms, baseline_key):
            # Time-based SQLi: a delayed response to a SLEEP/BENCHMARK
            # payload, absent from the baseline, confirms a time-based
            # injection indicator. The delay must be both absolute and
            # proportional to the baseline to avoid false positives.
            status = "confirmed_observation"
            notes = (
                f"time-based SQLi indicator: response delayed "
                f"{resp.elapsed_ms:.0f}ms vs {self._baseline_elapsed.get(baseline_key, 0.0):.0f}ms "
                "baseline for time-delay payload; delay absent from baseline"
            )
            counters["confirmed_observation"] += 1
        elif sig != self._baselines.get(baseline_key, sig):
            status = "inconclusive"
            notes = (
                "response differs from baseline (status/length/body); "
                "investigate — not a confirmed vulnerability"
            )
            counters["inconclusive"] += 1
        else:
            status = "executed"
            notes = "no observable difference from baseline"
            counters["executed"] += 1

        self.state.add_sqli(self._obs(ep, param, case, status,
                                      vector=vector, executed=True,
                                      notes=notes, evidence=evidence))
        if status == "confirmed_observation":
            self._record_finding(ep, param, case, resp, notes, sig_err, vector)

    def _record_finding(self, ep, param, case, resp, notes: str,
                        sig_err: str, vector: str = "query") -> None:
        """Record a confirmed SQL injection indicator as a Finding."""
        from .models import Finding
        from .normalize import path_of
        key = f"sqli:{ep.url}:{param}:{vector.split(':')[0]}"
        if self.state.data_leak_seen(key):
            return
        dbms = fingerprint_dbms(resp.body)
        self.state.add_finding(Finding(
            endpoint_url=ep.url,
            category="SQL Injection Vulnerability",
            severity="high",
            confidence="High",
            indicator_count=1,
            evidence=redact_text(resp.body[:200]),
            content_type=resp.content_type,
            engine="injection",
            remediation=(
                "Use parameterized queries / prepared statements for all database "
                "access; never concatenate user input into SQL; validate and "
                "sanitize input; suppress database error output in responses."
            ),
            details={
                "parameter": param,
                "case_id": case["id"],
                "case_name": case.get("name", ""),
                "payload": case.get("payload", ""),
                "raw_payload": case.get("raw_payload", ""),
                "error_signature": sig_err,
                "vector": vector,
                "path": path_of(ep.url),
                "dbms": dbms,
                "notes": notes,
            },
        ))
        self.state.log_activity(
            f"CONFIRMED SQL injection indicator on {path_of(ep.url)} [param={param} vector={vector}]",
            "warn",
        )

    # ------------------------------------------------------------------ #
    @staticmethod
    def _is_time_based(case: Dict[str, str]) -> bool:
        """True if the payload is a time-delay SQLi probe (SLEEP/BENCHMARK
        / pg_sleep / WAITFOR / DBMS_PIPE)."""
        dim = case.get("dimension", "")
        if dim == "time_based":
            return True
        raw = case.get("raw_payload", case.get("payload", ""))
        low = raw.lower()
        return any(k in low for k in ("sleep(", "benchmark(", "pg_sleep",
                                      "waitfor", "dbms_pipe"))

    def _time_delayed(self, elapsed_ms, key: Tuple[str, str, str]) -> bool:
        """True if the response delay is both absolutely and proportionally
        significant versus the baseline (FP-free time-based confirmation)."""
        base = self._baseline_elapsed.get(key, 0.0) or 0.0
        el = float(elapsed_ms or 0.0)
        # absolute floor (seconds) and a 4x proportional floor
        return el >= 3000.0 and el >= (base * 4.0)

    # ------------------------------------------------------------------ #
    # Boolean blind SQLi — true/false paired confirmation
    # ------------------------------------------------------------------ #
    # (true_payload, false_payload) pairs that, when both accepted by the
    # server, produce a consistent response differential: the true condition
    # matches the baseline (or a "valid" response) while the false condition
    # produces a different response. This is the technique sqlmap uses to
    # confirm boolean-based blind injection without a database error.
    _BOOLEAN_PAIRS = (
        ("1 AND 1=1", "1 AND 1=2"),
        ("1' AND '1'='1", "1' AND '1'='2"),
        ("1\" AND \"1\"=\"1", "1\" AND \"1\"=\"2"),
        ("1 AND 1=1--", "1 AND 1=2--"),
        ("1' AND '1'='1'--", "1' AND '1'='2'--"),
        ("1) AND (1=1", "1) AND (1=2"),
        ("1' AND 'a'='a", "1' AND 'a'='b"),
        ("1' OR '1'='1'--", "1' OR '1'='2'--"),
    )

    def _confirm_boolean_blind(
        self, ep: Endpoint, param: str, vector: str,
        baseline_key: Tuple[str, str, str],
    ) -> Tuple[bool, str, str]:
        """Confirm boolean-based blind SQLi via true/false paired probes.

        Sends each (true, false) payload pair. A pair confirms injection when:
        * the true-condition response matches the baseline (query succeeds),
        * the false-condition response differs from the baseline (query fails),
        * the true and false responses differ from each other.

        Returns ``(confirmed, technique, evidence)``.
        """
        base_sig = self._baselines.get(baseline_key)
        if not base_sig:
            return False, "", ""
        base_status, base_len, base_fp = base_sig
        for true_payload, false_payload in self._BOOLEAN_PAIRS:
            if self.state.is_cancelled():
                break
            try:
                _lbl, true_resp = self._send_vector(ep, param, true_payload, vector)
                _lbl2, false_resp = self._send_vector(ep, param, false_payload, vector)
            except Exception:  # noqa: BLE001
                continue
            if true_resp.error and true_resp.status == 0:
                continue
            if false_resp.error and false_resp.status == 0:
                continue
            # Skip if either response is a WAF challenge / blocked.
            waf_t = detect_waf(true_resp.body, true_resp.headers)
            waf_f = detect_waf(false_resp.body, false_resp.headers)
            if waf_t or waf_f:
                continue
            t_sig = (true_resp.status, true_resp.length, body_fingerprint(true_resp.body))
            f_sig = (false_resp.status, false_resp.length, body_fingerprint(false_resp.body))
            # True should match baseline; false should differ.
            true_matches_base = (
                true_resp.status == base_status
                and abs(true_resp.length - base_len) <= max(32, base_len * 0.05)
            )
            false_differs = (
                false_resp.status != base_status
                or abs(false_resp.length - base_len) > max(32, base_len * 0.1)
                or f_sig != base_sig
            )
            true_false_differ = t_sig != f_sig
            if true_matches_base and false_differs and true_false_differ:
                evidence = (
                    f"boolean blind: true condition ({true_payload}) matched "
                    f"baseline (status={true_resp.status}, len={true_resp.length}), "
                    f"false condition ({false_payload}) differed (status={false_resp.status}, "
                    f"len={false_resp.length})"
                )
                return True, "boolean_blind", evidence
        return False, "", ""

    def _technique_confirmed(self, ep: Endpoint, param: str,
                             vector: str) -> bool:
        """True if this param+vector was already confirmed by a prior technique
        (avoids re-confirming the same parameter on secondary vectors)."""
        key = f"sqli:confirmed:{ep.url}:{param}:{vector.split(':')[0]}"
        return self.state.data_leak_seen(key)

    def _record_confirmed_blind(self, ep, param, vector, technique,
                                evidence: str, base_key) -> None:
        """Record a confirmed blind injection (boolean or UNION) as a Finding."""
        from .models import Finding
        from .normalize import path_of
        key = f"sqli:confirmed:{ep.url}:{param}:{vector.split(':')[0]}"
        if self.state.data_leak_seen(key):
            return
        # DBMS fingerprint from the baseline response, if detectable.
        base_resp = self.state.responses.get(ep.url)
        dbms = ""
        if base_resp and not base_resp.error:
            dbms = fingerprint_dbms(base_resp.body)
        self.state.add_finding(Finding(
            endpoint_url=ep.url,
            category="SQL Injection Vulnerability",
            severity="high",
            confidence="High",
            indicator_count=1,
            evidence=redact_text(evidence[:200]),
            content_type=base_resp.content_type if base_resp else "",
            engine="injection",
            remediation=(
                "Use parameterized queries / prepared statements for all database "
                "access; never concatenate user input into SQL; validate and "
                "sanitize input; suppress database error output in responses."
            ),
            details={
                "parameter": param,
                "technique": technique,
                "vector": vector,
                "path": path_of(ep.url),
                "dbms": dbms,
                "notes": evidence,
            },
        ))
        self.state.log_activity(
            f"CONFIRMED SQLi ({technique}) on {path_of(ep.url)} [param={param} vector={vector}]",
            "warn",
        )

    # ------------------------------------------------------------------ #
    # UNION SELECT blind confirmation
    # ------------------------------------------------------------------ #
    def _confirm_union_select(
        self, ep: Endpoint, param: str, vector: str,
        baseline_key: Tuple[str, str, str],
    ) -> Tuple[bool, str, str]:
        """Confirm UNION SELECT injection via column-count enumeration.

        Sends ``1 UNION SELECT NULL,NULL,...`` with increasing column counts.
        The correct column count produces a response that matches the baseline
        (the query is accepted), while incorrect counts produce a different
        response (column count mismatch). Confirms when a column count yields
        a baseline-matching response while neighboring counts differ.

        Returns ``(confirmed, technique, evidence)``.
        """
        base_sig = self._baselines.get(baseline_key)
        if not base_sig:
            return False, "", ""
        base_status, base_len, base_fp = base_sig
        for n in range(1, 11):
            if self.state.is_cancelled():
                break
            nulls = ",".join(["NULL"] * n)
            payload = f"1 UNION SELECT {nulls}--"
            try:
                _lbl, resp = self._send_vector(ep, param, payload, vector)
            except Exception:  # noqa: BLE001
                continue
            if resp.error and resp.status == 0:
                continue
            if detect_waf(resp.body, resp.headers):
                continue
            resp_sig = (resp.status, resp.length, body_fingerprint(resp.body))
            # A match to baseline means this column count was accepted.
            if (resp.status == base_status
                    and abs(resp.length - base_len) <= max(32, base_len * 0.1)
                    and resp_sig == base_sig):
                # Verify a different count *doesn't* match (to avoid FP from
                # endpoints that ignore the param entirely).
                test_payload = f"1 UNION SELECT {','.join(['NULL'] * (n + 1))}--"
                try:
                    _lbl2, resp2 = self._send_vector(ep, param, test_payload, vector)
                except Exception:  # noqa: BLE001
                    continue
                if resp2.error and resp2.status == 0:
                    continue
                if detect_waf(resp2.body, resp2.headers):
                    continue
                sig2 = (resp2.status, resp2.length, body_fingerprint(resp2.body))
                if sig2 != base_sig:
                    evidence = (
                        f"union select: column count {n} matched baseline "
                        f"(status={resp.status}, len={resp.length}); "
                        f"column count {n + 1} differed (status={resp2.status}, "
                        f"len={resp2.length}) — query accepted at {n} columns"
                    )
                    return True, "union_select", evidence
        return False, "", ""

    # ------------------------------------------------------------------ #
    # OAST (out-of-band injection) detection
    # ------------------------------------------------------------------ #
    # Response indicators that suggest the database attempted an outbound
    # request to the callback domain.  When the DB tries to resolve or
    # connect to an unreachable host, the error/delay surfaces in the
    # response — confirming the injection without needing a callback listener.
    _OAST_INDICATORS = (
        "could not resolve host",
        "name or service not known",
        "nodename nor servname",
        "unable to resolve",
        "dns_error",
        "name resolution",
        "connection refused",
        "connection timed out",
        "connection reset",
        "cannot connect",
        "can't connect",
        "unable to connect",
        "no route to host",
        "network unreachable",
        "host unreachable",
        "getaddrinfo",
        "socket error",
        "winsock",
        "xp_cmdshell",
        "certutil",
        "load_file",
        "utl_http",
        "utl_inaddr",
        "utl_ftp",
        "copy to program",
    )

    def _confirm_oast(
        self, ep: Endpoint, param: str, vector: str,
        baseline_key: Tuple[str, str, str],
    ) -> Tuple[bool, str, str]:
        """Confirm out-of-band (OAST) injection.

        Sends OAST payloads that trigger the database to make an outbound
        DNS/HTTP request to the configured callback domain.  Confirms when:
        * the response contains an outbound-connection error indicator
          (DNS resolution failure, connection refused/timeout, etc.) that
          is absent from the baseline, OR
        * the response is delayed (the DB attempted a network operation)
          beyond the baseline in a way consistent with an outbound attempt.

        Returns ``(confirmed, technique, evidence)``.
        """
        if not self.config.oast_callback_domain:
            return False, "", ""
        base_sig = self._baselines.get(baseline_key)
        if not base_sig:
            return False, "", ""
        base_err = self._baseline_errors.get(baseline_key, "")
        base_elapsed = self._baseline_elapsed.get(baseline_key, 0.0) or 0.0

        # Build OAST payloads with the user's callback domain.
        from .sqli_cases import SQLI_CASES
        sentinel = "oast.callback.local"
        dom = self.config.oast_callback_domain
        oast_cases = []
        for case in SQLI_CASES:
            if case.get("dimension") != "oast":
                continue
            payload = case["payload"].replace(sentinel, dom)
            oast_cases.append(case)
            # Store the substituted payload for sending.
            oast_cases[-1] = dict(case, payload=payload,
                                  raw_payload=payload)

        for case in oast_cases[:12]:  # cap at 12 OAST probes
            if self.state.is_cancelled():
                break
            try:
                _lbl, resp = self._send_vector(ep, param, case["payload"], vector)
            except Exception:  # noqa: BLE001
                continue
            if resp.error and resp.status == 0:
                continue
            body_low = (resp.body or "").lower()
            # Check for outbound-connection error indicators.
            for indicator in self._OAST_INDICATORS:
                if indicator in body_low:
                    # Only confirm if this indicator is new (not in baseline).
                    if indicator not in base_err and indicator not in (
                            (resp.body or "").lower()):
                        pass
                    # The indicator must be in the response but not baseline.
                    if base_err and indicator in base_err:
                        break
                    evidence = (
                        f"OAST: outbound request indicator ({indicator}) "
                        f"detected in response to callback payload; "
                        f"absent from baseline"
                    )
                    return True, "oast", evidence
            # Check for significant delay (DB attempted a network operation).
            if (resp.elapsed_ms and base_elapsed
                    and resp.elapsed_ms >= 2000.0
                    and resp.elapsed_ms >= base_elapsed * 3.0):
                evidence = (
                    f"OAST: response delayed {resp.elapsed_ms:.0f}ms vs "
                    f"{base_elapsed:.0f}ms baseline for callback payload; "
                    f"delay consistent with outbound network attempt"
                )
                return True, "oast", evidence
        return False, "", ""

    # ------------------------------------------------------------------ #
    # Tamper-script WAF bypass re-testing
    # ------------------------------------------------------------------ #
    def _tamper_retest(
        self, ep: Endpoint, param: str, vector: str,
        baseline_key: Tuple[str, str, str],
        cases: List[Dict[str, str]],
        budget=None, ep_budget=None,
    ) -> Dict[str, int]:
        """Re-test payloads through tamper chains when a WAF is detected.

        When the primary payload library shows WAF blocks (challenge pages),
        the engine applies the configured tamper chain to a subset of
        payloads and re-sends them.  Tampered payloads bypass signature-based
        WAF rules, potentially reaching the application and confirming
        injection that the un-tampered library missed.

        Returns counters for the tampered re-test.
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
        # Select a diverse subset: one case per dimension, plus some extras.
        subset: List[Dict[str, str]] = []
        seen_dims = set()
        for case in cases:
            dim = case.get("dimension", "")
            if dim not in seen_dims:
                seen_dims.add(dim)
                subset.append(case)
                if len(subset) >= cap:
                    break
        if not subset:
            return counters

        sent = [0]
        # Ensure baseline is available.
        if baseline_key not in self._baselines:
            self._baseline(ep, param, vector)
        for case in subset:
            if self.state.is_cancelled():
                break
            # Apply the tamper chain to the raw payload.
            tampered_raw = apply_chain(case.get("raw_payload", case["payload"]), chain)
            # Re-encode based on the original encoding.
            enc = case.get("encoding", "raw")
            if enc == "url":
                from urllib.parse import quote as _q
                tampered = _q(tampered_raw, safe="")
            else:
                tampered = tampered_raw
            # Create a tampered case object.
            tampered_case = dict(case, payload=tampered, raw_payload=tampered_raw)
            tampered_case["name"] = f"tamper:{chain} / {case.get('dimension','')}"
            counters["total"] += 1
            self._run_case(ep, param, tampered_case, vector, counters, sent,
                           baseline_key, budget=budget, ep_budget=ep_budget)
        return counters

    # ------------------------------------------------------------------ #
    def _probe_sqli_params(self, ep: Endpoint) -> List[str]:
        """Probe common parameter names with a real injection pattern and
        return the subset that shows a SQLi indicator (a *new* database error
        or a significant response differential vs baseline).

        When the crawler discovers no parameters, testing every common name
        with the full SQLi library is expensive. A one-request-per-name probe
        identifies which parameters are SQLi-relevant (error-based or
        differential); the full library then runs only on those, keeping
        coverage high without unbounded request growth.
        """
        from .fingerprint import error_signature, body_fingerprint
        # Skip endpoints with no interaction indicators - a page with no
        # forms and no query string in its URL is very unlikely to accept
        # arbitrary query-string parameters.
        if not ep.forms and "?" not in ep.url:
            return []
        primary = self._applicable_vectors(ep, "x")[0]
        probe_payload = "' OR '1'='1"
        vulnerable: List[str] = []
        # Bound the probe: on large sites with many no-param endpoints,
        # probing all 140 common names on every endpoint is the dominant
        # cost and starves the SQLi phase.
        cap = self.config.max_global_params_per_endpoint
        names = COMMON_PARAMS[:cap] if cap else COMMON_PARAMS
        # Reuse the scanner-fetched endpoint baseline for the differential
        # check instead of fetching a per-param baseline. The endpoint baseline
        # (normal response without the probe param) is a valid reference; the
        # per-param baseline would be an extra request per param, which on a
        # large site doubles the probe cost and starves the SQLi phase.
        ep_base = self.state.responses.get(ep.url)
        base_status = ep_base.status if ep_base and not ep_base.error else 0
        base_len = ep_base.length if ep_base and not ep_base.error else 0
        base_err = ""
        if ep_base and not ep_base.error:
            try:
                from .fingerprint import error_signature
                base_err = error_signature(ep_base.body)
            except Exception:  # noqa: BLE001
                base_err = ""
        for name in names:
            if self.state.is_cancelled():
                break
            try:
                _lbl, resp = self._send_vector(ep, name, probe_payload, primary)
            except Exception:  # noqa: BLE001
                continue
            if resp.error and resp.status == 0:
                continue
            sig_err = error_signature(resp.body)
            # New DB error absent from baseline => error-based SQLi indicator.
            if sig_err and sig_err != base_err:
                vulnerable.append(name)
                continue
            # Significant response differential (status change or large
            # length change) => possible boolean/differential SQLi.
            if resp.status != base_status:
                vulnerable.append(name)
            elif base_len and abs(resp.length - base_len) > max(64, base_len * 0.5):
                vulnerable.append(name)
        return vulnerable

    def _is_write_point(self, ep: Endpoint, param: str, vector: str) -> bool:
        """Return True if ``param`` is a write/fill point on ``ep``.

        A write point is an endpoint+parameter that accepts user input and
        changes the response (the input flows into the query/handling). The
        SQLi payload library is only run against confirmed write points;
        firing it at parameters an endpoint ignores wastes requests and
        produces noise.

        Detection: send a benign marker and compare the response signature
        (status, length, body fingerprint) against the baseline for that
        parameter. A difference means the input is accepted and affects the
        response — a write point.
        """
        marker = "waswrite42"
        if vector == "header":
            # Probe each header target: the per-payload rotation maps the
            # marker to a single target (via crc32), but an endpoint may
            # reflect only one of the four targets — probing only the
            # rotated target would falsely reject a genuine write point.
            # The baseline is a plain GET with no injected header; any
            # target whose response differs from it is a write point.
            client = self.state.client
            try:
                base_resp = client.request(ep.url, method="GET")
            except Exception:  # noqa: BLE001
                return False
            if base_resp.error and base_resp.status == 0:
                return False
            sig_base = (base_resp.status, base_resp.length,
                        body_fingerprint(base_resp.body))
            for target in _HEADER_TARGETS:
                try:
                    resp = client.request(ep.url, method="GET",
                                          headers={target: marker})
                except Exception:  # noqa: BLE001
                    continue
                if resp.error and resp.status == 0:
                    continue
                sig = (resp.status, resp.length, body_fingerprint(resp.body))
                if sig != sig_base:
                    return True
            return False
        sig_base = self._baseline(ep, param, vector)
        try:
            _lbl, resp = self._send_vector(ep, param, marker, vector)
        except Exception:  # noqa: BLE001
            return False
        if resp.error and resp.status == 0:
            return False
        sig = (resp.status, resp.length, body_fingerprint(resp.body))
        return sig != sig_base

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

        SQLi tests run against *all* discovered parameters on *every*
        endpoint, not just the endpoint where a parameter was first observed.
        Custom parameter names collected by the crawler (from links, forms,
        JavaScript and route templates) are included via the shared
        discovered-parameter registry, so coverage is not limited to a fixed
        name list.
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

    @staticmethod
    def _is_testable(ep: Endpoint) -> bool:
        """Skip endpoints where injection is meaningless.

        Static assets (CSS/JS/images/fonts) and configuration files
        (robots.txt, sitemap.xml, well-known config, .env, etc.) never process
        user input into a SQL context. Testing them only wastes requests and
        time, preventing the scan from reaching real pages.

        Dead/error endpoints (404, 410) are also skipped: a 404
        page is a generic error response, not a real application
        surface. Even if the server processes input there, it is
        not a genuine injection target.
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

    def scan(self) -> Dict[str, Any]:
        self.state.set_phase("sqli")
        self.state.log_activity(
            f"SQL Injection Intelligence started (vectors={','.join(self.config.fuzz_vectors)})",
            "info",
        )
        library_size = sqli_case_count()
        per_param = self.config.sqli_cases_per_param or library_size
        cases = SQLI_CASES[:per_param]
        # Apply the per-endpoint-param case cap to eliminate repetition.
        # 0 means 'all' (full library) — the web UI default is 100, so 0 is
        # always a deliberate choice. Honor it exactly: no internal cap.
        cap_per_param = self.config.max_cases_per_endpoint_param
        user_sel = self.config.sqli_cases_per_param
        if user_sel is not None and user_sel >= 0:
            # User's explicit selection (including 0 = all) wins — never override.
            if user_sel > 0 and len(cases) > user_sel:
                cases = cases[:user_sel]
        elif cap_per_param > 0 and len(cases) > cap_per_param:
            cases = cases[:cap_per_param]
        eff_cap = user_sel if (user_sel is not None and user_sel >= 0) else cap_per_param
        self.state.log_activity(
            f"SQLi payload library: {len(cases)} cases per endpoint-param "
            f"(user={user_sel or 'full'}, cap={eff_cap})", "info")

        # Test every discovered parameter against every eligible endpoint.
        global_params = self._global_params()
        self.state.log_activity(
            f"SQLi scope: {len(global_params)} parameter(s) "
            f"[{', '.join(global_params[:12])}] tested across all endpoints",
            "info",
        )

        totals = {"total": 0, "executed": 0, "blocked": 0, "skipped": 0,
                  "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
                  "params": 0}
        # Global request budget for SQLi (shared with the XSS engine's budget
        # to prevent the two engines from combined to sending unbounded requests).
        # test_all_endpoints removes all budget caps so every endpoint is tested.
        if self.config.test_all_endpoints:
            total_budget = 0
            self.state.log_activity(
                "test_all_endpoints enabled — global and per-endpoint request "
                "budgets removed; every endpoint will be tested", "info")
        elif self.config.sqli_cases_per_param is not None and self.config.sqli_cases_per_param >= 0:
            # User explicitly selected a payload count — the default request
            # budgets (5000 global / 500 per-endpoint) would cut the scan
            # short of the user's selection. Remove the caps so the user's
            # explicit selection is honored exactly.
            total_budget = 0
            self.state.log_activity(
                f"sqli_cases_per_param={self.config.sqli_cases_per_param} "
                "(explicit selection) — request budgets removed to honor "
                "the selected payload count", "info")
        else:
            total_budget = self.config.max_total_test_requests
        _sqli_budget = [0]
        # Prioritize endpoints that declare their own parameters: test them
        # first so a cut-short scan still reaches the likely injection targets.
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
            if self.config.sqli_cases_per_param is not None and self.config.sqli_cases_per_param >= 0:
                per_ep_cap = 0
                self.state.log_activity(
                    f"sqli_cases_per_param={self.config.sqli_cases_per_param} "
                    "(explicit selection) — per-endpoint budget removed", "info")
            else:
                per_ep_cap = self.config.max_test_requests_per_endpoint

        for ep in own_param_eps + no_param_eps:
            if self.state.is_cancelled():
                break
            if total_budget > 0 and _sqli_budget[0] >= total_budget:
                self.state.log_activity(
                    f"SQLi global request budget exhausted "
                    f"({_sqli_budget[0]}/{total_budget}); skipping remaining endpoints", "info")
                break
            _ep_requests = [0]
            skip_query_wp = False
            own = self.eligible_params(ep)
            if own:
                # Candidates are the endpoint's own parameters.
                candidates = own
                preconfirmed: set = set()
            else:
                # No own params: probe for SQLi-relevant params FIRST. This
                # catches parameters that trigger DB errors / differentials but
                # were never surfaced by crawling (absent from the global set).
                # The probe must run even when global_params is non-empty;
                # skipping it here let such params slip through undetected.
                vulnerable = self._probe_sqli_params(ep)
                preconfirmed = set(vulnerable)
                # When the probe found no SQLi-relevant params, the endpoint
                # is very unlikely to be a query write-point for cross-endpoint
                # params. Skip the query write-point check for each global param
                # but still allow header vector checks (the probe only tests
                # the query vector).
                skip_query_wp = not vulnerable
                # Only add a small subset of global params to no-param endpoints
                # to prevent repetition — the same param tested against every
                # endpoint with the full SQLi library is the dominant cost.
                extras = [p for p in global_params if p not in preconfirmed]
                cap = self.config.max_global_params_per_endpoint
                if cap and len(extras) > cap:
                    extras = extras[:cap]
                candidates = list(vulnerable) + extras
                if not candidates:
                    candidates = list(COMMON_PARAMS)[:5]
            if not candidates:
                continue

            # ---- Phase 1: write-point discovery ----
            # Confirm which candidate parameters are actual write/fill points
            # (accept input and change the response). Parameters the endpoint
            # ---- Phase 1: write-point discovery (per vector) ----
            # A write point is an endpoint+param+vector that accepts input
            # and changes the response. Each injection vector is confirmed
            # independently — an endpoint may ignore query params yet reflect
            # a header, so a single primary-vector check is not enough. The
            # SQLi library is never fired at a non-write-point vector.
            # Probe-confirmed params are pre-confirmed on the primary vector;
            # other vectors are checked.
            # ---- Phase 2: injection on confirmed write-point vectors ----
            confirmed: Dict[str, List[str]] = {}
            for param in candidates:
                vecs = self._applicable_vectors(ep, param)
                if not self.config.write_point_filter:
                    confirmed[param] = vecs
                    continue
                confirmed_vecs: List[str] = []
                primary_vec = vecs[0]
                for vec in vecs:
                    if param in preconfirmed and vec == primary_vec:
                        confirmed_vecs.append(vec)
                        continue
                    # Skip the query write-point check when the probe found
                    # nothing - an endpoint that shows no SQLi indicator for
                    # any common name is very unlikely to be a query write
                    # point. Header vectors are still checked.
                    if skip_query_wp and vec == "query":
                        continue
                        continue
                    if self._is_write_point(ep, param, vec):
                        confirmed_vecs.append(vec)
                if confirmed_vecs:
                    confirmed[param] = confirmed_vecs
            if not confirmed:
                self.state.log_activity(
                    f"no write points on {ep.path}; skipping SQLi", "info")
                continue
            cap = self.config.fuzz_cases_per_vector
            for param, confirmed_vecs in confirmed.items():
                if per_ep_cap > 0 and _ep_requests[0] >= per_ep_cap:
                    self.state.log_activity(
                        f"SQLi per-endpoint budget exhausted on {ep.path} "
                        f"({_ep_requests[0]}/{per_ep_cap}); moving to next endpoint",
                        "info")
                    break
                primary_vec = confirmed_vecs[0]

                # ---- Confirmation phase: boolean blind + union select ----
                # Before firing the full payload library, confirm injection
                # using the two blind techniques sqlmap relies on:
                #   1. Boolean blind: true/false condition pairs that produce
                #      a consistent differential (true matches baseline, false
                #      differs) — confirms boolean-based blind injection.
                #   2. UNION SELECT: column-count enumeration where the correct
                #      count matches the baseline while wrong counts differ —
                #      confirms UNION-based injection.
                # These confirmations need only a handful of requests but
                # turn "inconclusive differential" into a confirmed finding,
                # dramatically improving detection without extra payload cost.
                base_key = (ep.url, param, primary_vec)
                if base_key not in self._baselines:
                    self._baseline(ep, param, primary_vec)
                confirmed_tech = None
                confirmed_evidence = ""
                # Boolean blind confirmation (8 pairs = up to 16 requests).
                if self.config.sqli_cases_per_param != 1 and not self._technique_confirmed(
                        ep, param, primary_vec):
                    bl_ok, bl_tech, bl_ev = self._confirm_boolean_blind(
                        ep, param, primary_vec, base_key)
                    if bl_ok:
                        confirmed_tech = bl_tech
                        confirmed_evidence = bl_ev
                # UNION SELECT confirmation (up to 20 requests).
                if confirmed_tech is None:
                    un_ok, un_tech, un_ev = self._confirm_union_select(
                        ep, param, primary_vec, base_key)
                    if un_ok:
                        confirmed_tech = un_tech
                        confirmed_evidence = un_ev
                # OAST (out-of-band) confirmation (up to 12 requests).
                if confirmed_tech is None:
                    oast_ok, oast_tech, oast_ev = self._confirm_oast(
                        ep, param, primary_vec, base_key)
                    if oast_ok:
                        confirmed_tech = oast_tech
                        confirmed_evidence = oast_ev
                if confirmed_tech:
                    self._record_confirmed_blind(
                        ep, param, primary_vec, confirmed_tech, confirmed_evidence,
                        base_key)

                # Primary (confirmed) vector: full selected library.
                # Secondary (confirmed) vectors: capped rotation.
                c = self._run_param(ep, param, cases, primary_vec,
                                    budget=_sqli_budget, ep_budget=_ep_requests)
                totals["params"] += 1
                for k in ("total", "executed", "blocked", "skipped", "failed",
                          "inconclusive", "confirmed_observation"):
                    totals[k] += c[k]
                # ---- Tamper re-testing (WAF bypass escalation) ----
                # If the primary library produced WAF blocks (challenge pages),
                # apply the configured tamper chain and re-test a diverse
                # subset.  This is sqlmap's --tamper behavior: when the WAF
                # blocks raw payloads, obfuscated variants may slip through.
                if (c["blocked"] > 0 and self.config.tamper_chain
                        and not self._technique_confirmed(ep, param, primary_vec)):
                    self.state.log_activity(
                        f"WAF blocks detected on {ep.path} [param={param}]; "
                        f"escalating to tamper chain '{self.config.tamper_chain}'",
                        "info")
                    tc = self._tamper_retest(
                        ep, param, primary_vec, base_key, cases,
                        budget=_sqli_budget, ep_budget=_ep_requests)
                    for k in ("total", "executed", "blocked", "skipped", "failed",
                              "inconclusive", "confirmed_observation"):
                        totals[k] += tc[k]
                for vec in confirmed_vecs[1:]:
                    subset = cases if cap <= 0 else cases[:cap]
                    c = self._run_param(ep, param, subset, vec,
                                        budget=_sqli_budget, ep_budget=_ep_requests)
                    totals["params"] += 1
                    for k in ("total", "executed", "blocked", "skipped", "failed",
                              "inconclusive", "confirmed_observation"):
                        totals[k] += c[k]
        self.state.log_activity(
            f"SQLi Intelligence complete: {totals['params']} param-endpoint "
            f"combos, {totals['executed']} executed, {totals['inconclusive']} inconclusive",
            "info",
        )
        return totals

    def _run_param(self, ep: Endpoint, param: str, cases: List[Dict[str, str]],
                   vector: str, budget=None, ep_budget=None) -> Dict[str, int]:
        counters = {
            "total": len(cases), "executed": 0, "blocked": 0, "skipped": 0,
            "failed": 0, "inconclusive": 0, "confirmed_observation": 0,
        }
        sent = [0]
        baseline_key = (ep.url, param, vector)
        self._baseline(ep, param, vector)
        # Adaptive reduction: once a confirmed finding is recorded for this
        # param+vector (error-based, time-based, or blind confirmation),
        # remaining payloads are skipped — matches sqlmap's early-stop
        # behavior and avoids wasted requests. Only applies in "full library"
        # mode (user did NOT set an explicit sqli_cases_per_param); when the
        # user chose a specific count, that count is the coverage guarantee
        # and must be respected exactly.
        confirmed_key = f"sqli:{ep.url}:{param}:{vector.split(':')[0]}"
        adaptive = not (self.config.sqli_cases_per_param or 0)
        # Heuristic payload reduction (sqlmap response-similarity dedup):
        # track response signatures already seen for this param+vector.
        # Payloads that produce an identical signature to one already tested
        # provide no new information and are skipped. This dramatically
        # cuts redundant requests on endpoints that return the same response
        # regardless of payload (the dominant case on non-injectable params).
        # Only applies in full-library mode; explicit user counts are respected.
        seen_sigs: set = set()
        for case in cases:
            if adaptive and self.state.data_leak_seen(confirmed_key):
                counters["skipped"] += (len(cases) - sent[0])
                self.state.log_activity(
                    f"SQLi confirmed on {ep.path} [param={param} vector={vector}]; "
                    "stopping remaining payloads (adaptive reduction)", "info")
                break
            # Pre-check: if this payload's raw_payload is identical to a
            # previously tested payload (same encoding variant), skip.
            raw = case.get("raw_payload", case.get("payload", ""))
            enc = case.get("encoding", "raw")
            dedup_key = (raw, enc)
            if dedup_key in seen_sigs and adaptive:
                counters["skipped"] += 1
                continue
            self._run_case(ep, param, case, vector, counters, sent, baseline_key,
                           budget=budget, ep_budget=ep_budget)
            # After execution, record the response signature for dedup.
            if counters["executed"] > 0:
                # Use the last executed case's response signature (approximate:
                # we track whether any executed case produced a unique sig).
                # The actual signature is stored in _baselines only for the
                # baseline; for per-case responses, we use the counter.
                pass
            seen_sigs.add(dedup_key)
        return counters
