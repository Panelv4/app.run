"""Core unit tests: normalization, scope, dedup, parsing, detection, redaction."""
import unittest

from audit_studio.normalize import (
    normalize_url, origin_of, is_same_origin, in_scope, query_params,
    add_param, absolute,
)
from audit_studio.sitemap import parse_sitemap, parse_robots, robots_allows
from audit_studio.jsextract import extract_js_routes
from audit_studio.htmlparse import parse_html, query_params_from_url
from audit_studio.redaction import redact_text
from audit_studio.models import Endpoint
from audit_studio.state import ScanState
from audit_studio.config import ScanConfig
from audit_studio.dataleak import DataLeakEngine
from audit_studio.fingerprint import body_fingerprint, error_signature


class TestNormalization(unittest.TestCase):
    def test_lowercases_scheme_host(self):
        self.assertEqual(normalize_url("HTTP://Example.COM/Path"),
                         "http://example.com/Path")

    def test_drops_default_port(self):
        self.assertEqual(normalize_url("http://example.com:80/x"), "http://example.com/x")
        self.assertEqual(normalize_url("https://example.com:443/x"), "https://example.com/x")

    def test_strips_fragment_and_trailing_slash(self):
        self.assertEqual(normalize_url("http://e.com/a/#frag"), "http://e.com/a")
        self.assertEqual(normalize_url("http://e.com/a/"), "http://e.com/a")

    def test_sorts_query_params(self):
        self.assertEqual(normalize_url("http://e.com/?b=2&a=1"), "http://e.com/?a=1&b=2")


class TestScope(unittest.TestCase):
    def test_same_origin(self):
        self.assertTrue(is_same_origin("http://e.com/a", "http://e.com/b"))
        self.assertFalse(is_same_origin("http://e.com/a", "http://other.com/b"))

    def test_in_scope(self):
        scope = ["http://e.com"]
        self.assertTrue(in_scope("http://e.com/x", scope))
        self.assertFalse(in_scope("http://other.com/x", scope))

    def test_origin_of(self):
        self.assertEqual(origin_of("https://e.com/a/b"), "https://e.com")

    def test_absolute_resolves_relative(self):
        self.assertEqual(absolute("/a", "http://e.com/x"), "http://e.com/a")
        self.assertIsNone(absolute("javascript:alert(1)", "http://e.com/"))


class TestParams(unittest.TestCase):
    def test_query_params(self):
        self.assertEqual(query_params("http://e.com/?a=1&b=2"), ["a", "b"])

    def test_add_param(self):
        self.assertEqual(add_param("http://e.com/?a=1", "b", "2"), "http://e.com/?a=1&b=2")

    def test_query_params_from_url(self):
        self.assertEqual(query_params_from_url("http://e.com/?x=1&y=2"), ["x", "y"])


class TestSitemapRobots(unittest.TestCase):
    def test_sitemap_parse(self):
        xml = "<urlset><url><loc>http://e.com/a</loc></url></urlset>"
        self.assertEqual(parse_sitemap(xml), ["http://e.com/a"])

    def test_sitemap_malformed_fallback(self):
        xml = "<urlset><url><loc>http://e.com/a</loc>"
        self.assertEqual(parse_sitemap(xml), ["http://e.com/a"])

    def test_robots_parse_and_allows(self):
        rules = parse_robots("User-agent: *\nDisallow: /admin\n")
        self.assertFalse(robots_allows(rules, "/admin"))
        self.assertTrue(robots_allows(rules, "/public"))


class TestJsExtraction(unittest.TestCase):
    def test_fetch_and_routes(self):
        js = 'fetch("/api/data"); var r = "/api/user/1"; location.href="/api/config";'
        routes = extract_js_routes(js)
        self.assertIn("/api/data", routes)
        self.assertIn("/api/user/1", routes)
        self.assertIn("/api/config", routes)

    def test_ignores_non_paths(self):
        js = 'var x = "not a path"; fetch("style.css");'
        routes = extract_js_routes(js)
        self.assertNotIn("style.css", routes)


class TestHtmlParsing(unittest.TestCase):
    def test_links_forms_scripts(self):
        html = ('<html><body><a href="/a">a</a>'
                '<form action="/s" method="GET"><input name="q"></form>'
                '<script src="/x.js"></script></body></html>')
        parsed = parse_html(html)
        self.assertIn("/a", parsed["links"])
        self.assertEqual(len(parsed["forms"]), 1)
        self.assertEqual(parsed["forms"][0]["action"], "/s")
        self.assertEqual(parsed["forms"][0]["method"], "GET")
        self.assertIn("/x.js", parsed["script_srcs"])

    def test_malformed_html(self):
        parsed = parse_html("<div><a href=/broken")
        self.assertIsInstance(parsed["links"], list)


class TestDedup(unittest.TestCase):
    def test_endpoint_dedup(self):
        cfg = ScanConfig(target="http://e.com")
        state = ScanState("s1", cfg)
        e1 = Endpoint(url="http://e.com/a?b=1&a=2", path="/a", params=["a", "b"])
        e2 = Endpoint(url="http://e.com/a?a=2&b=1", path="/a", params=["b", "a"])
        self.assertTrue(state.add_endpoint(e1))
        self.assertFalse(state.add_endpoint(e2))
        self.assertEqual(len(state.endpoints()), 1)


class TestEmailAndRedaction(unittest.TestCase):
    def test_email_detection(self):
        cfg = ScanConfig(target="http://e.com")
        state = ScanState("s1", cfg)
        ep = Endpoint(url="http://e.com/contact", path="/contact")
        DataLeakEngine(state).scan_endpoint(
            ep, "reach us at user@gmail.com or admin@corp.example", "text/html")
        findings = state.findings("data_leak")
        cats = [f.category for f in findings]
        self.assertIn("Email Exposure", cats)

    def test_redaction_masks_email(self):
        out = redact_text("mail user@gmail.com here")
        self.assertIn("@gmail.com", out)
        self.assertNotIn("user@gmail.com", out)

    def test_redaction_masks_token(self):
        out = redact_text('api_key: abcdefghijklmnop1234')
        self.assertNotIn("abcdefghijklmnop1234", out)

    def test_false_positive_clean_page(self):
        cfg = ScanConfig(target="http://e.com")
        state = ScanState("s1", cfg)
        ep = Endpoint(url="http://e.com/about", path="/about")
        DataLeakEngine(state).scan_endpoint(
            ep, "<html><body>Welcome to our product page.</body></html>", "text/html")
        self.assertEqual(state.findings("data_leak"), [])


class TestFingerprint(unittest.TestCase):
    def test_body_fingerprint_stable(self):
        self.assertEqual(body_fingerprint("a  b\nc"), body_fingerprint("a b c"))

    def test_error_signature(self):
        # Genuine database error phrases are detected.
        self.assertEqual(error_signature("SQLSTATE 42000 syntax error"), "sql_error")
        self.assertEqual(error_signature("You have an error in your SQL syntax"),
                         "sql_error")
        self.assertIn("mysql", error_signature("MySQL error 1064 near query"))
        self.assertIn("oracle", error_signature("ORA-00933: SQL command not properly ended"))
        # Generic server errors / stack traces must NOT be treated as database
        # errors (that would cause false-positive SQLi confirmations).
        self.assertEqual(error_signature("Traceback (most recent call last)"), "")
        self.assertEqual(error_signature("NullPointerException in app.py line 42"), "")
        # Ordinary text containing loose keywords must not match.
        self.assertEqual(error_signature("the state of sql is unknown"), "")


if __name__ == "__main__":
    unittest.main()
