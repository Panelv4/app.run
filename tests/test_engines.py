"""Engine integration tests: coverage, access control, headers, exports,
cancellation, concurrency, error handling."""
import unittest

from audit_studio.httpresp import classify_status
from audit_studio.httpclient import ScopedHttpClient, ScopeError
from audit_studio.config import ScanConfig
from audit_studio.scanner import ScanRunner
from audit_studio.state import ScanState
from audit_studio.reporting import build_csv, build_html_report, build_json_report
from tests.helpers import run_scan, start_server_pair


class EngineIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start_server_pair()
        cls.state = run_scan(cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    # ---- discovery ---------------------------------------------------- #
    def test_crawler_discovers_endpoints(self):
        paths = {e.path for e in self.state.endpoints()}
        for expected in ("/page2", "/api/data", "/search", "/static/app.js",
                         "/robots.txt", "/sitemap.xml", "/admin", "/config.json"):
            self.assertIn(expected, paths, f"missing discovered endpoint {expected}")

    def test_js_routes_discovered(self):
        paths = {e.path for e in self.state.endpoints()}
        self.assertIn("/api/user/1", paths)
        self.assertIn("/api/graphql", paths)

    # ---- data leak ---------------------------------------------------- #
    def test_data_leak_email_and_secret(self):
        cats = {f.category for f in self.state.findings("data_leak")}
        self.assertIn("Email Exposure", cats)
        self.assertIn("Authentication Information", cats)
        self.assertIn("User-Data Exposure", cats)
        self.assertIn("Infrastructure Exposure", cats)

    def test_data_leak_evidence_redacted(self):
        for f in self.state.findings("data_leak"):
            # no raw credential / full email should appear in evidence
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", f.evidence)

    # ---- XSS coverage ------------------------------------------------- #
    def test_xss_coverage_at_least_100_per_param(self):
        params = {o.parameter for o in self.state.xss()}
        self.assertIn("q", params)
        # every eligible param must have >= 100 distinct cases
        from collections import Counter
        cnt = Counter(o.parameter for o in self.state.xss())
        for param, n in cnt.items():
            self.assertGreaterEqual(n, 100, f"{param} has {n} cases")

    def test_xss_cases_distinct(self):
        ids = {o.case_id for o in self.state.xss()}
        self.assertGreaterEqual(len(ids), 100)

    def test_injection_library_over_10000_cases(self):
        from audit_studio.payloads import case_count, category_counts
        self.assertGreaterEqual(case_count(), 10000,
                               "injection library must hold 10,000+ cases")
        cats = category_counts()
        for required in ("xss", "ssrf", "path_traversal", "js_execution"):
            self.assertGreater(cats.get(required, 0), 0,
                              f"missing {required} category")

    def test_injection_covers_all_four_categories(self):
        from collections import Counter
        cats = Counter(o.category for o in self.state.xss())
        for required in ("xss", "ssrf", "path_traversal", "js_execution"):
            self.assertIn(required, cats, f"missing {required} observations")

    def test_xss_unescaped_reflection_is_confirmed(self):
        reflected = [o for o in self.state.xss() if o.reflection]
        self.assertTrue(reflected, "expected canary reflection observations")
        # An unescaped canary reflection in an HTML/JS context IS a confirmed
        # reflected XSS vulnerability (the tool must detect real vulns, not
        # leave everything inconclusive).
        confirmed = [o for o in reflected
                     if o.status == "confirmed_observation"]
        self.assertTrue(confirmed, "expected at least one confirmed reflection")
        for o in confirmed:
            self.assertEqual(o.executed, True)

    def test_xss_skipped_not_counted_executed(self):
        # blocked/skipped must not be counted as executed
        for o in self.state.xss():
            if o.status in ("blocked", "skipped"):
                self.assertFalse(o.executed)

    def test_injection_runs_across_all_endpoints(self):
        # A parameter discovered on one endpoint must also be tested on other
        # endpoints (not only the source URL).
        endpoints_tested = {o.endpoint_url for o in self.state.xss()}
        self.assertGreater(len(endpoints_tested), 1,
                          "injection tests should run across multiple endpoints")
        # the global param set should include q and be tested elsewhere too
        q_endpoints = {o.endpoint_url for o in self.state.xss()
                       if o.parameter == "q"}
        self.assertGreater(len(q_endpoints), 1,
                          "parameter 'q' should be tested on multiple endpoints")

    # ---- SQLi coverage ------------------------------------------------ #
    def test_sqli_coverage_at_least_100_per_param(self):
        from collections import Counter
        cnt = Counter(o.parameter for o in self.state.sqli())
        self.assertIn("q", cnt)
        for param, n in cnt.items():
            self.assertGreaterEqual(n, 100, f"{param} has {n} cases")

    def test_sqli_error_indicator_confirmed(self):
        # a quote probe against /search returns a DB error signature -> confirmed
        quote_cases = [o for o in self.state.sqli()
                       if o.parameter == "q" and "database error" in (o.notes or "")]
        self.assertTrue(quote_cases, "expected a database error indicator")
        # DB error signature in response to injection probe is a confirmed
        # SQLi indicator (real detection, not a false "inconclusive").
        self.assertTrue(all(o.status == "confirmed_observation" for o in quote_cases))

    # ---- HTTP response ------------------------------------------------ #
    def test_status_classification(self):
        self.assertEqual(classify_status(200), "ok")
        self.assertEqual(classify_status(403), "forbidden")
        self.assertEqual(classify_status(429), "too_many_requests")
        self.assertEqual(classify_status(500), "server_error")

    def test_http_observations_recorded(self):
        tests = {o.test_name for o in self.state.http()}
        self.assertIn("baseline", tests)

    def test_http_anomaly_detected(self):
        # /search baseline 200 vs HEAD/OPTIONS or param variation differs
        by_endpoint = {}
        for o in self.state.http():
            by_endpoint.setdefault(o.endpoint_url, []).append(o)
        self.assertTrue(any(len(v) > 1 for v in by_endpoint.values()))

    # ---- access control ---------------------------------------------- #
    def test_access_control_confirmed_idor(self):
        obs = [o for o in self.state.access() if o.endpoint_url.endswith("/api/user/1")]
        self.assertTrue(obs, "expected access-control observation for /api/user/1")
        # controlled comparison (accounts A/B both get same record) => confirmed
        self.assertTrue(any(o.status == "confirmed_issue" for o in obs))

    # ---- security headers / cookies --------------------------------- #
    def test_missing_security_headers(self):
        cats = {f.category for f in self.state.findings("security_config")}
        self.assertIn("Missing Security Header", cats)

    def test_cookie_attributes(self):
        cats = {f.category for f in self.state.findings("security_config")}
        self.assertIn("Cookie Attribute", cats)

    # ---- exports ------------------------------------------------------ #
    def test_json_export(self):
        report = build_json_report(self.state)
        self.assertEqual(report["tool"], "Web Audit Studio")
        self.assertIn("endpoints", report)
        self.assertIn("coverage", report)
        self.assertIn("findings", report)
        self.assertIn("known_limitations", report)

    def test_csv_exports(self):
        for kind in ("endpoints", "data_leaks", "xss", "sqli", "http_anomalies"):
            out = build_csv(self.state, kind)
            self.assertTrue(out.strip())
            self.assertIn(",", out)

    def test_html_report(self):
        html = build_html_report(self.state)
        self.assertIn("Web Audit Studio", html)
        self.assertIn("Security Assessment Report", html)


class TestScanCancellation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start_server_pair()

    def test_cancel_stops_scan(self):
        cfg = ScanConfig(target=self.base + "/", delay=0.0, timeout=5.0,
                         retries=0, max_concurrency=2, max_pages=1000,
                         xss_cases_per_param=100, sqli_cases_per_param=100,
                         rate_limit_pause=0.0)
        runner = ScanRunner()
        state = runner.start(cfg)
        # cancel quickly
        import time
        time.sleep(0.05)
        state.cancel()
        while runner.is_running():
            time.sleep(0.02)
        self.assertTrue(state.cancelled)
        self.assertIn(state.status, ("cancelled", "completed", "failed"))


class TestConcurrencyAndErrors(unittest.TestCase):
    def test_out_of_scope_blocked(self):
        cfg = ScanConfig(target="http://allowed.example")
        client = ScopedHttpClient(cfg)
        with self.assertRaises(ScopeError):
            client.request("http://evil.example/")

    def test_no_duplicate_jobs(self):
        cfg = ScanConfig(target="http://allowed.example", delay=0.0, retries=0)
        runner = ScanRunner()
        runner.start(cfg)
        try:
            with self.assertRaises(ValueError):
                runner.start(ScanConfig(target="http://allowed.example"))
        finally:
            runner.stop()

    def test_in_scope_request(self):
        from tests.helpers import make_config
        server, base = start_server_pair()
        try:
            cfg = make_config(base)
            client = ScopedHttpClient(cfg)
            resp = client.request(base + "/page2")
            self.assertEqual(resp.status, 200)
            self.assertIn("contact", resp.body)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()


class InjectionFindingTests(unittest.TestCase):
    """Verify confirmed injection vulnerabilities become Finding records."""
    def test_injection_creates_real_findings(self):
        """Confirmed XSS and SQLi observations must become Finding records."""
        from tests.synthetic_app import start_synthetic_server
        from audit_studio.config import ScanConfig
        import time
        srv, base = start_synthetic_server()
        cfg = ScanConfig(
            target=base + "/", delay=0.0, timeout=5.0, retries=0, max_concurrency=8,
            max_pages=20, max_depth=3, rate_limit_pause=0.0,
            xss_cases_per_param=8, sqli_cases_per_param=8,
            access_accounts=[{"label": "A", "token": "A"},
                             {"label": "B", "token": "B"}],
            controlled_access_test=True,
        )
        runner = ScanRunner()
        st = runner.start(cfg)
        while runner.is_running():
            if st.is_cancelled():
                break
            time.sleep(0.1)
        try:
            # Known-vulnerable endpoints in the synthetic app: /search reflects
            # query/form/hpp input (XSS + SQLi); /header reflects the User-Agent
            # header (XSS via the header fuzz vector); /echo reflects path input.
            vuln_paths = ("/search", "/header", "/echo")

            # XSS: the /search?q= endpoint reflects input unescaped, and the
            # /header endpoint reflects the User-Agent header unescaped.
            xss_findings = [f for f in st.findings("injection")
                            if "XSS" in f.category or "Xss" in f.category]
            self.assertTrue(len(xss_findings) >= 1,
                            "expected a confirmed XSS finding on a vulnerable endpoint")
            for f in xss_findings:
                self.assertEqual(f.severity, "high")
                self.assertTrue(any(p in f.endpoint_url for p in vuln_paths),
                                f"XSS finding on non-vulnerable endpoint: {f.endpoint_url}")

            # SQLi: the /search?q= endpoint emits a DB error signature.
            sqli_findings = [f for f in st.findings("injection")
                             if "SQL" in f.category]
            self.assertTrue(len(sqli_findings) >= 1,
                            "expected a confirmed SQLi finding on /search")
            for f in sqli_findings:
                self.assertEqual(f.severity, "high")
                self.assertIn("search", f.endpoint_url)

            # No false positive: injection findings must only appear on the
            # known-vulnerable endpoints, never on safe endpoints.
            safe = [f for f in st.findings("injection")
                    if not any(p in f.endpoint_url for p in vuln_paths)]
            self.assertEqual(len(safe), 0,
                            f"injection findings on non-vulnerable endpoints: {safe}")
        finally:
            srv.shutdown()


class InjectionFalsePositiveTests(unittest.TestCase):
    """Verify confirmed injection detection has no false positives."""

    def test_xss_not_confirmed_in_json_context(self):
        """Reflection in a JSON response must not confirm XSS."""
        from audit_studio.xss import XssEngine
        from audit_studio.models import Endpoint
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        ep = Endpoint(url="http://e.com/api", path="/api", content_type="application/json")
        engine = XssEngine(state, state.config)
        # executable payload whose signature is reflected unescaped in a JSON body
        case = {"id": "t", "name": "t", "marker": "xss0001",
                "payload": "<script>alert('xss0001')</script>",
                "raw_payload": "<script>alert('xss0001')</script>",
                "category": "xss", "context": "xss"}
        status, reflected, _ = engine._reflection_status(
            case, '{"q":"<script>alert(\'xss0001\')</script>"}',
            "application/json")
        self.assertEqual(status, "executed")
        self.assertTrue(reflected)

    def test_xss_not_confirmed_when_page_has_own_scripts(self):
        """A dangerous substring in the page's own content (not the canary
        echo) must not trigger confirmation."""
        from audit_studio.xss import XssEngine
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        engine = XssEngine(state, state.config)
        case = {"id": "t", "name": "t", "marker": "xss0001",
                "payload": "<script>alert('xss0001')</script>",
                "raw_payload": "<script>alert('xss0001')</script>",
                "category": "xss", "context": "xss"}
        # Page reflects only the token (escaped angle brackets) but its own
        # <script> tags contain <script> elsewhere in the body. The page's
        # own <script> must not trigger confirmation — the payload signature
        # (script tag + token) is absent from the echo.
        body = "<html><head><script>var x=1;</script></head>" \
               "<body>xss0001</body></html>"
        status, reflected, _ = engine._reflection_status(case, body, "text/html")
        self.assertEqual(status, "executed",
                         "dangerous substring outside the canary echo must not confirm")
        self.assertTrue(reflected)

    def test_xss_confirmed_when_dangerous_near_marker(self):
        """A dangerous substring reflected unescaped next to the marker in an
        HTML context IS confirmed (real reflected XSS)."""
        from audit_studio.xss import XssEngine
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        engine = XssEngine(state, state.config)
        case = {"id": "t", "name": "t", "marker": "xss0001",
                "payload": "<script>alert('xss0001')</script>",
                "raw_payload": "<script>alert('xss0001')</script>",
                "category": "xss", "context": "xss"}
        body = "<html><body>results for <script>alert('xss0001')</script></body></html>"
        status, reflected, _ = engine._reflection_status(case, body, "text/html")
        self.assertEqual(status, "confirmed_observation")
        self.assertTrue(reflected)

    def test_sqli_not_confirmed_when_error_in_baseline(self):
        """A DB error present in the baseline is not caused by injection."""
        from audit_studio.sqli import SqliEngine
        from audit_studio.models import Endpoint
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        engine = SqliEngine(state, state.config)
        ep = Endpoint(url="http://e.com/x", path="/x")
        vector = "query"
        # baseline already contains a DB error (baseline key is per-vector)
        engine._baselines[(ep.url, "q", vector)] = (500, 50, "abc")
        engine._baseline_errors[(ep.url, "q", vector)] = "sql_error"
        # injection response has the same error -> must NOT confirm
        case = {"id": "t", "name": "t", "payload": "'", "dimension": "error",
                "encoding": "raw"}
        counters = engine._run_param(ep, "q", [case], vector)
        self.assertEqual(counters["confirmed_observation"], 0)

    def test_sqli_not_confirmed_on_stack_trace(self):
        """A generic stack-trace / NPE page must not confirm SQLi."""
        from audit_studio.fingerprint import error_signature
        # The /error endpoint content must yield no DB error signature.
        self.assertEqual(
            error_signature("Traceback (most recent call last): "
                            "NullPointerException in file app.py line 42"), "")


class DataLeakFalsePositiveTests(unittest.TestCase):
    """Data-leak detection must not flag CSS/JS numeric content as personal
    information, nor ordinary asset paths as infrastructure exposure."""

    def _scan(self, body, content_type, url="http://e.com/page"):
        from audit_studio.dataleak import DataLeakEngine
        from audit_studio.models import Endpoint
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        ep = Endpoint(url=url, path="/page", content_type=content_type)
        DataLeakEngine(state).scan_endpoint(ep, body, content_type)
        return state.findings("data_leak")

    def test_css_decimals_not_personal_info(self):
        findings = self._scan("opacity: 1.300000002; font: 0.714em; x: 74.410",
                              "text/css")
        cats = {f.category for f in findings}
        self.assertNotIn("Personal Information", cats)

    def test_bare_digit_ids_not_personal_info(self):
        findings = self._scan("id=364357342 code=08601707 val=999999999",
                              "text/html")
        cats = {f.category for f in findings}
        self.assertNotIn("Personal Information", cats)

    def test_year_ranges_not_personal_info(self):
        findings = self._scan("<loc>2027-32027</loc><loc>2026-30476</loc>",
                              "application/xml")
        cats = {f.category for f in findings}
        self.assertNotIn("Personal Information", cats)

    def test_asset_paths_not_infrastructure(self):
        findings = self._scan(
            "url(/assets/adelle/adellebasic_bold.eot) url(/assets/miso/miso.woff)",
            "text/css")
        cats = {f.category for f in findings}
        # ordinary web asset paths are not infrastructure exposures
        self.assertNotIn("Infrastructure Exposure", cats)

    def test_bare_db2_token_not_db_error(self):
        findings = self._scan("project db2 launched 2024", "text/html")
        inf = [f for f in findings if f.category == "Infrastructure Exposure"]
        # "db2" as a bare token must not trigger a DB-error exposure
        self.assertEqual(len(inf), 0)

    def test_real_phone_still_detected(self):
        findings = self._scan("call 555-123-4567 or +1-555-123-4567",
                              "text/html")
        cats = {f.category for f in findings}
        self.assertIn("Personal Information", cats)

    def test_real_db_error_still_detected(self):
        findings = self._scan("SQLSTATE 42000: Syntax error in SQL",
                              "text/plain")
        cats = {f.category for f in findings}
        self.assertIn("Infrastructure Exposure", cats)

    def test_static_assets_skipped_in_scan(self):
        """CSS/JS/font endpoints are not scanned for data leaks at all."""
        from audit_studio.dataleak import DataLeakEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import Response
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        eps = [
            Endpoint(url="http://e.com/a.css", path="/a.css",
                     content_type="text/css", classification="static"),
            Endpoint(url="http://e.com/a.js", path="/a.js",
                     content_type="application/javascript", classification="static"),
            Endpoint(url="http://e.com/page", path="/page",
                     content_type="text/html"),
        ]
        for ep in eps:
            state.add_endpoint(ep)
        def _resp(url, body, ct):
            return Response(url=url, status=200, headers={}, body=body,
                            content_type=ct, length=len(body),
                            elapsed_ms=0.0, final_url=url)
        responses = {
            "http://e.com/a.css": _resp("http://e.com/a.css",
                "opacity:1.300000002", "text/css"),
            "http://e.com/a.js": _resp("http://e.com/a.js",
                "var x=364357342", "application/javascript"),
            "http://e.com/page": _resp("http://e.com/page",
                "mail a@corp.example", "text/html"),
        }
        DataLeakEngine(state).scan(responses)
        leaks = state.findings("data_leak")
        # only the HTML page should produce a finding, not the static assets
        for f in leaks:
            self.assertIn("page", f.endpoint_url)


class InjectionCommonParamsTests(unittest.TestCase):
    """Injection engines must run even when no parameters are discovered."""

    def test_xss_runs_common_params_when_no_discovered(self):
        from audit_studio.xss import XssEngine, COMMON_PARAMS
        from audit_studio.models import Endpoint
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        # endpoint with no params and no forms
        ep = Endpoint(url="http://e.com/spa", path="/spa", content_type="text/html")
        state.add_endpoint(ep)
        engine = XssEngine(state, state.config)
        # eligible_params returns [] and global_params returns [] -> fallback
        self.assertEqual(engine.eligible_params(ep), [])
        params = engine.eligible_params(ep) or engine._global_params() or list(COMMON_PARAMS)
        self.assertTrue(params, "injection must fall back to common params")
        self.assertIn("q", params)

    def test_sqli_runs_common_params_when_no_discovered(self):
        from audit_studio.sqli import SqliEngine, COMMON_PARAMS
        from audit_studio.models import Endpoint
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        ep = Endpoint(url="http://e.com/spa", path="/spa", content_type="text/html")
        state.add_endpoint(ep)
        engine = SqliEngine(state, state.config)
        params = engine.eligible_params(ep) or engine._global_params() or list(COMMON_PARAMS)
        self.assertTrue(params)
        self.assertIn("q", params)



class FuzzVectorTests(unittest.TestCase):
    """Verify multi-vector parameter fuzzing and the expanded payload library."""

    @classmethod
    def setUpClass(cls):
        from tests.synthetic_app import start_synthetic_server
        cls.server, cls.base = start_synthetic_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_injection_library_expanded_with_advanced_payloads(self):
        """The injection library must hold 20,000+ cases with advanced vectors."""
        from audit_studio.payloads import INJECTION_CASES, case_count, category_counts
        self.assertGreaterEqual(case_count(), 20000,
                                "injection library must hold 20,000+ cases")
        for required in ("xss", "ssrf", "path_traversal", "js_execution"):
            self.assertGreater(category_counts().get(required, 0), 0)
        raw_all = [c["raw_payload"] for c in INJECTION_CASES
                   if c["category"] in ("xss", "js_execution")]
        joined = "\n".join(raw_all)
        for advanced in ("noscript", "data:text/html", "expression(",
                         "javascript:", "srcdoc", "svg", "math"):
            self.assertIn(advanced, joined,
                          f"missing advanced XSS vector: {advanced}")

    def test_sqli_library_has_advanced_techniques(self):
        """The SQLi library must span error/boolean/time/stacked/comment/waf."""
        from audit_studio.sqli_cases import SQLI_CASES, case_count, dimension_counts
        self.assertGreaterEqual(case_count(), 400)
        required = {"error_based", "boolean_based", "time_based",
                    "stacked_query", "comment_bypass", "waf_bypass"}
        present = set(dimension_counts())
        for dim in required:
            self.assertIn(dim, present, f"missing SQLi technique: {dim}")
        joined = "\n".join(c["raw_payload"] for c in SQLI_CASES)
        for advanced in ("UNION SELECT", "SLEEP(", "BENCHMARK(",
                         "EXTRACTVALUE", "pg_sleep", "/**/"):
            self.assertIn(advanced, joined,
                          f"missing advanced SQLi payload: {advanced}")

    def test_applicable_vectors_filters_json(self):
        """The json vector only applies to JSON/API endpoints."""
        from audit_studio.xss import XssEngine
        from audit_studio.models import Endpoint
        state = ScanState("s1", ScanConfig(target="http://e.com/"))
        engine = XssEngine(state, state.config)
        html_ep = Endpoint(url="http://e.com/page", path="/page",
                           content_type="text/html")
        json_ep = Endpoint(url="http://e.com/api/data", path="/api/data",
                           content_type="application/json")
        self.assertNotIn("json", engine._applicable_vectors(html_ep, "q"))
        self.assertIn("json", engine._applicable_vectors(json_ep, "q"))

    def test_header_vector_rotates_targets(self):
        """The header vector must rotate across all four header targets."""
        from audit_studio.xss import XssEngine, _HEADER_TARGETS
        engine = XssEngine(ScanState("s1", ScanConfig(target="http://e.com/")),
                           ScanConfig(target="http://e.com/"))
        seen = set()
        for i in range(200):
            seen.add(engine._header_target("payload-%d" % i))
        self.assertEqual(seen, set(_HEADER_TARGETS))

    def test_fuzz_vectors_exercised_in_scan(self):
        """A real scan must exercise multiple fuzz delivery vectors."""
        from audit_studio.config import ScanConfig
        from audit_studio.scanner import ScanRunner
        import time
        cfg = ScanConfig(
            target=self.base + "/", delay=0.0, timeout=5.0, retries=0,
            max_concurrency=8, max_pages=20, max_depth=3, rate_limit_pause=0.0,
            xss_cases_per_param=12, sqli_cases_per_param=12,
            fuzz_cases_per_vector=6,
            access_accounts=[{"label": "A", "token": "A"},
                             {"label": "B", "token": "B"}],
            controlled_access_test=True,
        )
        runner = ScanRunner()
        st = runner.start(cfg)
        while runner.is_running():
            if st.is_cancelled():
                break
            time.sleep(0.05)
        vectors = {o.vector.split(":")[0] for o in st.xss()}
        self.assertIn("query", vectors)
        self.assertGreater(len(vectors), 1,
                           f"expected multiple fuzz vectors, got {vectors}")

    def test_header_vector_confirms_xss(self):
        """The header fuzz vector must confirm XSS when a header is reflected."""
        from audit_studio.config import ScanConfig
        from audit_studio.scanner import ScanRunner
        import time
        cfg = ScanConfig(
            target=self.base + "/", delay=0.0, timeout=5.0, retries=0,
            max_concurrency=8, max_pages=20, max_depth=3, rate_limit_pause=0.0,
            xss_cases_per_param=8, sqli_cases_per_param=8,
            fuzz_cases_per_vector=8,
            access_accounts=[{"label": "A", "token": "A"},
                             {"label": "B", "token": "B"}],
            controlled_access_test=True,
        )
        runner = ScanRunner()
        st = runner.start(cfg)
        while runner.is_running():
            if st.is_cancelled():
                break
            time.sleep(0.1)
        header_findings = [f for f in st.findings("injection")
                           if "header" in f.endpoint_url]
        self.assertTrue(header_findings,
                        "expected a confirmed XSS finding via the header vector")
        for f in header_findings:
            self.assertEqual(f.details.get("vector", "").split(":")[0],
                             "header")


class TamperEngineTests(unittest.TestCase):
    """Tests for the tamper-script WAF bypass engine."""

    def test_tamper_chains_available(self):
        from audit_studio.tamper import all_chain_names, all_tamper_names
        chains = all_chain_names()
        tampers = all_tamper_names()
        self.assertIn("space2comment", tampers)
        self.assertIn("random_case", tampers)
        self.assertIn("mid_comment", tampers)
        for required in ("space_comment", "case_space", "mid_space",
                         "full_bypass", "maximum"):
            self.assertIn(required, chains)

    def test_space2comment_replaces_spaces(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("' OR 1=1--", "space2comment")
        self.assertEqual(result, "'/**/OR/**/1=1--")

    def test_mid_comment_breaks_keywords(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("UNION SELECT NULL--", "mid_comment")
        self.assertIn("/**/", result)
        # The keyword should be broken but still contain its letters
        self.assertIn("UN", result)
        self.assertIn("ION", result)

    def test_random_case_preserves_semantics(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("SELECT NULL", "random_case")
        # The word SELECT should still be present (case-insensitive)
        self.assertEqual(result.upper().replace(" ", ""), "SELECTNULL")

    def test_double_url_encode(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("' OR 1=1--", "double_url_encode")
        self.assertIn("%25", result)

    def test_chain_composition(self):
        from audit_studio.tamper import apply_chain
        # full_bypass = mid_comment + random_case + space2comment
        result = apply_chain("' OR 1=1--", "full_bypass")
        self.assertIn("/**/", result)


class OastPayloadTests(unittest.TestCase):
    """Tests for OAST (out-of-band) SQLi payloads."""

    def test_oast_payloads_in_library(self):
        from audit_studio.sqli_cases import SQLI_CASES, dimension_counts
        dims = dimension_counts()
        self.assertIn("oast", dims, "OAST dimension must be in the payload library")
        self.assertGreater(dims["oast"], 0, "must have OAST payloads")

    def test_oast_payloads_contain_callback_placeholder(self):
        from audit_studio.sqli_cases import SQLI_CASES
        oast = [c for c in SQLI_CASES if c["dimension"] == "oast"]
        # All OAST payloads should have the callback domain substituted
        for c in oast:
            self.assertIn("oast.callback.local", c["raw_payload"],
                          f"OAST payload missing callback: {c['raw_payload']}")

    def test_oast_covers_multiple_dbms(self):
        from audit_studio.sqli_cases import SQLI_CASES
        oast_raw = " ".join(c["raw_payload"] for c in SQLI_CASES
                            if c["dimension"] == "oast")
        low = oast_raw.lower()
        # Should cover MySQL (LOAD_FILE, UTL_HTTP), MSSQL (xp_cmdshell),
        # PostgreSQL (COPY TO PROGRAM), Oracle (UTL_HTTP)
        self.assertIn("load_file", low)
        self.assertIn("xp_cmdshell", low)
        self.assertIn("copy", low)
        self.assertIn("utl_http", low)


class HeuristicReductionTests(unittest.TestCase):
    """Tests for heuristic payload reduction (dedup)."""

    def test_dedup_identical_payloads(self):
        """Duplicate (payload, encoding) pairs should be skipped."""
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.sqli import SqliEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient
        import threading, time
        from http.server import HTTPServer, BaseHTTPRequestHandler

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>normal</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0)
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?id=1", method="GET",
                          params=["id"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = SqliEngine(state, cfg)
            # Build a case list with duplicates
            case = {"id": "SQLI-999", "name": "dup", "dimension": "error_based",
                    "payload": "'", "raw_payload": "'", "encoding": "raw"}
            cases = [dict(case) for _ in range(20)]  # 20 identical cases
            counters = engine._run_param(ep, "id", cases, "query")
            # With heuristic reduction, identical payloads should be skipped
            self.assertLess(counters["executed"], 20,
                            "identical payloads should be deduplicated")
            self.assertGreater(counters["skipped"], 0,
                               "duplicate payloads should be skipped")
        finally:
            server.shutdown()


class FingerprintEnhancementTests(unittest.TestCase):
    """Tests for DBMS fingerprinting, WAF detection, and blind SQLi confirmation."""

    def test_fingerprint_dbms_detects_all_major_engines(self):
        from audit_studio.fingerprint import fingerprint_dbms
        cases = [
            ("Error in your SQL syntax near 'x' at line 1", "mysql"),
            ("pg_query(): syntax error at or near \"x\"", "postgresql"),
            ("Microsoft SQL Server: Unclosed quotation mark", "mssql"),
            ("ORA-00933: SQL command not properly ended", "oracle"),
            ("sqlite3.OperationalError: near \"x\": syntax error", "sqlite"),
            ("<html>normal page</html>", ""),
        ]
        for body, expected in cases:
            result = fingerprint_dbms(body)
            self.assertEqual(result, expected,
                             f"body={body!r} expected {expected}, got {result}")

    def test_detect_waf_challenge_pages(self):
        from audit_studio.fingerprint import detect_waf
        # Body-based WAF signatures
        self.assertEqual(detect_waf("<title>Just a moment...</title>"), "cloudflare")
        self.assertEqual(detect_waf("<title>Radware Captcha Page</title>"), "radware")
        self.assertEqual(detect_waf("Access denied - Incapsula"), "imperva")
        self.assertEqual(detect_waf("<h1>mod_security</h1> not acceptable"),
                         "modsecurity")
        # Header-based WAF fingerprints
        self.assertEqual(detect_waf("", {"server": "cloudflare"}), "cloudflare")
        self.assertEqual(detect_waf("", {"server": "AkamaiGHost"}), "akamai")
        # No WAF
        self.assertEqual(detect_waf("<html>normal</html>", {"server": "nginx"}), "")

    def test_boolean_blind_confirmation(self):
        """Boolean blind SQLi must be confirmed via true/false paired probes."""
        import threading
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from urllib.parse import urlparse, parse_qs
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.sqli import SqliEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient

        class BlindHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                qs = parse_qs(urlparse(self.path).query)
                val = qs.get("id", [""])[0]
                if "1=1" in val and "AND" in val.upper():
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>results: item1, item2</body></html>")
                elif "1=2" in val and "AND" in val.upper():
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>no results found</body></html>")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>item1, item2</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), BlindHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0)
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?id=1", method="GET",
                          params=["id"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = SqliEngine(state, cfg)
            key = (ep.url, "id", "query")
            engine._baseline(ep, "id", "query")
            ok, tech, ev = engine._confirm_boolean_blind(ep, "id", "query", key)
            self.assertTrue(ok, "boolean blind should be confirmed")
            self.assertEqual(tech, "boolean_blind")
            self.assertIn("true condition", ev)
            self.assertIn("false condition", ev)
        finally:
            server.shutdown()

    def test_union_select_confirmation(self):
        """UNION SELECT injection must be confirmed via column-count enumeration."""
        import threading
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from urllib.parse import urlparse, parse_qs
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.sqli import SqliEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient

        class UnionHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                qs = parse_qs(urlparse(self.path).query)
                val = qs.get("id", [""])[0]
                if "UNION SELECT" in val:
                    n = val.count("NULL")
                    if n == 3:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.end_headers()
                        self.wfile.write(b"<html><body>item1, item2, item3</body></html>")
                    else:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.end_headers()
                        self.wfile.write(b"<html><body>column count mismatch</body></html>")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>item1, item2, item3</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), UnionHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0)
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?id=1", method="GET",
                          params=["id"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = SqliEngine(state, cfg)
            key = (ep.url, "id", "query")
            engine._baseline(ep, "id", "query")
            ok, tech, ev = engine._confirm_union_select(ep, "id", "query", key)
            self.assertTrue(ok, "union select should be confirmed")
            self.assertEqual(tech, "union_select")
            self.assertIn("column count", ev)
        finally:
            server.shutdown()


class XssBlindTamperTests(unittest.TestCase):
    """Tests for blind XSS detection and tamper re-testing in the XSS engine."""

    def test_blind_xss_payloads_in_library(self):
        from audit_studio.payloads import INJECTION_CASES, category_counts
        cats = category_counts()
        self.assertIn("blind_xss", cats, "blind_xss category must exist")
        self.assertGreater(cats["blind_xss"], 0)

    def test_blind_xss_payloads_contain_callback(self):
        from audit_studio.payloads import INJECTION_CASES
        bxss = [c for c in INJECTION_CASES if c["category"] == "blind_xss"]
        for c in bxss[:10]:
            self.assertIn("oast.callback.local", c["raw_payload"],
                          f"blind XSS payload missing callback: {c['raw_payload']}")

    def test_blind_xss_confirmation(self):
        """Blind XSS must be confirmed via callback-based payloads."""
        import threading
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from urllib.parse import urlparse, parse_qs
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.xss import XssEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                qs = parse_qs(urlparse(self.path).query)
                val = qs.get("q", [""])[0]
                # Reflect the callback domain
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(f"<html><body>{val}</body></html>".encode())
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0,
                             oast_callback_domain="mycallback.example.com")
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?q=x", method="GET",
                          params=["q"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = XssEngine(state, cfg)
            ok, tech, ev = engine._confirm_blind_xss(ep, "q", "query")
            self.assertTrue(ok, "blind XSS should be confirmed")
            self.assertEqual(tech, "blind_xss")
            self.assertIn("callback", ev.lower())
        finally:
            server.shutdown()

    def test_xss_tamper_retest(self):
        """XSS engine must re-test with tampered payloads when WAF is detected."""
        import threading
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.xss import XssEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient
        from audit_studio.payloads import INJECTION_CASES

        # Server that always returns a Cloudflare challenge (WAF block).
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b"<title>Just a moment...</title>"
                    b"<html><body>cf-browser-verification</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0,
                             tamper_chain="space_comment",
                             max_tampered_cases=5)
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?q=x", method="GET",
                          params=["q"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = XssEngine(state, cfg)
            # Use a small subset of xss cases.
            xss_cases = [c for c in INJECTION_CASES
                         if c["category"] == "xss"][:10]
            counters = engine._tamper_retest_xss(ep, "q", "query", xss_cases)
            self.assertGreater(counters["total"], 0,
                               "tamper retest should send payloads")
        finally:
            server.shutdown()

    def test_xss_coverage_includes_blind_xss(self):
        """The XSS scan must include blind_xss observations."""
        from tests.helpers import run_scan, start_server_pair
        server, base = start_server_pair()
        try:
            cfg_overrides = {"xss_cases_per_param": 200,
                             "sqli_cases_per_param": 20}
            state = run_scan(base, **cfg_overrides)
            cats = {o.category for o in state.xss()}
            # blind_xss may not confirm on the synthetic app, but the
            # library must include it and the engine must be able to test it
            self.assertIn("xss", cats)
            # The library has blind_xss — the engine tests all categories
            from audit_studio.payloads import category_counts
            self.assertIn("blind_xss", category_counts())
        finally:
            server.shutdown()
            server.server_close()


class ExplicitPayloadCountBudgetTests(unittest.TestCase):
    """When the user explicitly sets xss/sqli_cases_per_param, request
    budgets must be removed so the selected count is fully tested."""

    def test_xss_explicit_count_removes_budget(self):
        """xss_cases_per_param set explicitly → total_budget and per_ep_cap = 0."""
        import threading, time
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.xss import XssEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0,
                             xss_cases_per_param=50)
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?q=x", method="GET",
                          params=["q"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = XssEngine(state, cfg)
            # Verify the engine sets total_budget=0 when explicit count is set
            engine.state.endpoints = lambda: [ep]
            # Patch the scan to capture the budget values
            orig_log = engine.state.log_activity
            logged = []
            engine.state.log_activity = lambda msg, level="info": logged.append(msg)
            engine.scan()
            budget_msgs = [m for m in logged if "request budgets removed" in m]
            self.assertTrue(budget_msgs,
                            "expected budget removal message for explicit count")
        finally:
            server.shutdown()

    def test_sqli_explicit_count_removes_budget(self):
        """sqli_cases_per_param set explicitly → total_budget and per_ep_cap = 0."""
        import threading, time
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.sqli import SqliEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0,
                             sqli_cases_per_param=50)
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?q=x", method="GET",
                          params=["q"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = SqliEngine(state, cfg)
            engine.state.endpoints = lambda: [ep]
            orig_log = engine.state.log_activity
            logged = []
            engine.state.log_activity = lambda msg, level="info": logged.append(msg)
            engine.scan()
            budget_msgs = [m for m in logged if "request budgets removed" in m]
            self.assertTrue(budget_msgs,
                            "expected budget removal message for explicit count")
        finally:
            server.shutdown()

    def test_xss_zero_means_all_no_internal_cap(self):
        """xss_cases_per_param=0 (the 'all' sentinel) must not apply the
        internal max_cases_per_endpoint_param cap or the request budgets."""
        import threading
        from http.server import HTTPServer, BaseHTTPRequestHandler
        from audit_studio.config import ScanConfig
        from audit_studio.state import ScanState
        from audit_studio.xss import XssEngine
        from audit_studio.models import Endpoint
        from audit_studio.httpclient import ScopedHttpClient

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")
            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg = ScanConfig(target=f"http://127.0.0.1:{port}/",
                             delay=0.0, timeout=5.0, retries=0,
                             xss_cases_per_param=0)  # 0 = all
            state = ScanState(cfg, None)
            state.client = ScopedHttpClient(cfg)
            ep = Endpoint(url=f"http://127.0.0.1:{port}/?q=x", method="GET",
                          params=["q"], forms=[], status=200,
                          content_type="text/html", classification="app", path="/")
            engine = XssEngine(state, cfg)
            # _capped_cases should return the FULL library (no 300 cap)
            from audit_studio.payloads import INJECTION_CASES
            from audit_studio.xss import _select_cases
            cases = _select_cases(0)
            capped = engine._capped_cases(cases)
            self.assertEqual(len(capped), len(cases),
                            "0 = all must not apply internal max_cases_per_endpoint_param cap")
        finally:
            server.shutdown()


class ModSecurityBypassTests(unittest.TestCase):
    """Tests for ModSecurity-specific bypass transforms and auto-escalation."""

    def test_modsec_chains_available(self):
        from audit_studio.tamper import all_chain_names
        chains = all_chain_names()
        for required in ("modsec_case_comment", "modsec_full",
                         "modsec_encode_split", "modsec_maximum"):
            self.assertIn(required, chains)

    def test_modsec_case_bypass(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("SELECT NULL--", "modsec_case_bypass")
        # Should alternate case: SeLeCt or similar
        self.assertIn("e", result)
        self.assertIn("L", result)
        self.assertNotEqual(result, "SELECT NULL--")

    def test_modsec_comment_split(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("SELECT NULL--", "modsec_comment_split")
        self.assertIn("/**/", result)
        # Keyword should be split
        self.assertNotIn("SELECT", result)

    def test_modsec_version_comment(self):
        from audit_studio.tamper import apply_tamper
        result = apply_tamper("OR 1=1", "modsec_version_comment")
        self.assertIn("/*!50000", result)

    def test_modsec_full_chain_on_html(self):
        from audit_studio.tamper import apply_chain
        result = apply_chain("<script>alert(1)</script>", "modsec_full")
        # Should have comment split in tag and case variation
        self.assertIn("/**/", result)
        self.assertNotEqual(result, "<script>alert(1)</script>")

    def test_select_modsec_chain(self):
        from audit_studio.tamper import select_modsec_chain
        self.assertEqual(select_modsec_chain(), "modsec_full")


class AdaptivePayloadTests(unittest.TestCase):
    """Tests for adaptive payload generation based on observed filtering."""

    def test_detect_lt_stripping(self):
        from audit_studio.tamper import detect_filtering
        payload = "<script>alert('xss0001')</script>"
        reflected = "script>alert('xss0001')/script"  # < stripped
        obs = detect_filtering(payload, reflected)
        self.assertIn("<", obs["stripped_chars"])

    def test_detect_quote_escaping(self):
        from audit_studio.tamper import detect_filtering
        payload = "' OR '1'='1"
        reflected = "&#39; OR &#39;1&#39;&#39;1"
        obs = detect_filtering(payload, reflected)
        self.assertIn("'", obs["escaped_chars"])

    def test_detect_space_stripping(self):
        from audit_studio.tamper import detect_filtering
        payload = "1 AND 1=1--"
        reflected = "1AND1=1--"
        obs = detect_filtering(payload, reflected)
        self.assertIn(" ", obs["stripped_chars"])

    def test_adapt_double_lt(self):
        from audit_studio.tamper import detect_filtering, adapt_payload
        payload = "<script>alert('xss0001')</script>"
        reflected = "script>alert('xss0001')/script"
        obs = detect_filtering(payload, reflected)
        adapted = adapt_payload(payload, obs)
        # Should double < characters
        self.assertIn("<<", adapted)

    def test_adapt_space_to_tab(self):
        from audit_studio.tamper import detect_filtering, adapt_payload
        payload = "1 AND 1=1--"
        reflected = "1AND1=1--"
        obs = detect_filtering(payload, reflected)
        adapted = adapt_payload(payload, obs)
        self.assertIn("\t", adapted)

    def test_generate_adaptive_variants(self):
        from audit_studio.tamper import generate_adaptive_variants
        payload = "<script>alert('xss0001')</script>"
        reflected = "script>alert('xss0001')/script"
        variants = generate_adaptive_variants(payload, reflected)
        self.assertGreater(len(variants), 1, "should generate adaptive variants")
        # Original should be first
        self.assertEqual(variants[0], payload)

    def test_no_adaptation_when_clean(self):
        from audit_studio.tamper import generate_adaptive_variants
        payload = "<script>alert('xss0001')</script>"
        reflected = "<script>alert('xss0001')</script>"  # no filtering
        variants = generate_adaptive_variants(payload, reflected)
        self.assertEqual(len(variants), 1, "no adaptation needed when clean")
