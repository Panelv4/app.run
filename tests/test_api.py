"""UI API integration tests: launch the local server and exercise the REST API."""
import http.client
import json
import time
import unittest

from audit_studio.server import create_server
from tests.helpers import start_server_pair


class UIAPIIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.synth_server, cls.synth_base = start_server_pair()
        cls.was_server = create_server("127.0.0.1", 0)
        cls.was_port = cls.was_server.server_address[1]
        import threading

        cls.thread = threading.Thread(target=cls.was_server.serve_forever, daemon=True)
        cls.thread.start()
        # obtain a CSRF token via the index page
        conn = http.client.HTTPConnection("127.0.0.1", cls.was_port)
        conn.request("GET", "/")
        resp = conn.getresponse()
        cls.csrf = resp.getheader("Set-Cookie").split("was_csrf=")[1].split(";")[0]
        resp.read()
        conn.close()

        # run a scan once so all tests share the completed results
        cls.scan_started = cls._post("/api/scan/start", {
            "target": cls.synth_base + "/",
            "config": {"delay": 0.0, "retries": 0, "timeout": 5.0,
                       "max_concurrency": 4, "max_pages": 40, "max_depth": 3,
                       "xss_cases_per_param": 100, "sqli_cases_per_param": 100},
        })
        cls._wait_for_completion()

    @classmethod
    def tearDownClass(cls):
        cls.was_server.shutdown()
        cls.synth_server.shutdown()

    @classmethod
    def _req(cls, method, path, body=None, csrf=True):
        conn = http.client.HTTPConnection("127.0.0.1", cls.was_port)
        headers = {}
        if csrf:
            headers["X-CSRF-Token"] = cls.csrf
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path,
                     body=json.dumps(body) if body is not None else None,
                     headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, data

    @classmethod
    def _post(cls, path, body):
        return cls._req("POST", path, body=body, csrf=True)

    @classmethod
    def _wait_for_completion(cls):
        deadline = time.time() + 90
        while time.time() < deadline:
            status, data = cls._req("GET", "/api/status", csrf=False)
            payload = json.loads(data)
            if not payload.get("running"):
                return
            time.sleep(0.3)
        raise AssertionError("scan did not complete in time")

    def test_status_endpoint(self):
        status, data = self._req("GET", "/api/status", csrf=False)
        self.assertEqual(status, 200)
        payload = json.loads(data)
        self.assertIn("running", payload)
        self.assertIn("scan", payload)

    def test_overview(self):
        status, data = self._req("GET", "/api/overview", csrf=False)
        self.assertEqual(status, 200)
        overview = json.loads(data)
        self.assertGreater(overview["summary"]["endpoints"], 0)

    def test_csrf_required(self):
        status, data = self._req("POST", "/api/scan/start",
                                 body={"target": self.synth_base + "/"}, csrf=False)
        self.assertEqual(status, 403)

    def test_endpoints_list(self):
        status, data = self._req("GET", "/api/endpoints?page_size=50", csrf=False)
        self.assertEqual(status, 200)
        eps = json.loads(data)
        self.assertGreater(eps["total"], 0)
        paths = {e["path"] for e in eps["items"]}
        self.assertIn("/page2", paths)

    def test_findings_and_coverage(self):
        status, data = self._req("GET", "/api/findings?engine=data_leak", csrf=False)
        self.assertEqual(status, 200)
        self.assertGreater(json.loads(data)["total"], 0)
        status, data = self._req("GET", "/api/coverage", csrf=False)
        self.assertEqual(status, 200)

    def test_json_report(self):
        status, data = self._req("GET", "/api/report/json", csrf=False)
        self.assertEqual(status, 200)
        report = json.loads(data)
        self.assertEqual(report["tool"], "Web Audit Studio")

    def test_csv_download(self):
        status, data = self._req("GET", "/api/report/csv/endpoints", csrf=False)
        self.assertEqual(status, 200)
        self.assertIn("url", data)

    def test_html_report(self):
        status, data = self._req("GET", "/api/report/html", csrf=False)
        self.assertEqual(status, 200)
        self.assertIn("Web Audit Studio", data)


if __name__ == "__main__":
    unittest.main()
