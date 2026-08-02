import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files

import requests

from appsec_framework.web import (
    MAX_RESPONSE_BYTES,
    WebScanner,
    candidate_base_urls,
)
from examples.vulnerable_demo_server import DemoHandler


class QuietSoft404Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"generic login page"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class LargeResponseHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"x" * (MAX_RESPONSE_BYTES + 1)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class WebScannerTests(unittest.TestCase):
    def start_server(self, handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return server.server_address[1]

    def scanner(self, wordlist=None):
        return WebScanner(
            timeout=1,
            verify_tls=False,
            fuzz_wordlist=wordlist,
            fuzz_limit=100,
            skip_fuzz=wordlist is None,
            request_delay=0,
        )

    def test_demo_detects_all_documented_findings_on_arbitrary_port(self):
        port = self.start_server(DemoHandler)
        wordlist = str(files("appsec_framework").joinpath("data/common-web.txt"))
        output = self.scanner(wordlist).scan_service("127.0.0.1", port)

        self.assertEqual(output.base_url, f"http://127.0.0.1:{port}")
        self.assertEqual(output.status_code, 200)
        self.assertEqual(len(output.issues), 7)
        self.assertEqual(
            {issue.id for issue in output.issues},
            {
                "missing_csp",
                "missing_clickjacking_protection",
                "missing_nosniff",
                "cors_misconfiguration",
                "exposed_sensitive_path",
                "potential_js_secret",
            },
        )
        self.assertEqual([path.url.rsplit("/", 1)[-1] for path in output.discovered_paths], ["admin"])
        secret = next(issue for issue in output.issues if issue.id == "potential_js_secret")
        self.assertIn("<redacted", secret.evidence)
        self.assertNotIn("fake_demo_key", secret.evidence)

    def test_soft_200_pages_are_not_reported_as_sensitive_files(self):
        port = self.start_server(QuietSoft404Handler)
        output = self.scanner().scan_service("127.0.0.1", port)
        self.assertFalse(any(issue.id == "exposed_sensitive_path" for issue in output.issues))

    def test_response_size_limit_is_enforced(self):
        port = self.start_server(LargeResponseHandler)
        with self.assertRaises(requests.RequestException):
            self.scanner()._get(f"http://127.0.0.1:{port}/")

    def test_scheme_candidates_support_nonstandard_ports(self):
        self.assertEqual(candidate_base_urls("example.test", 7000)[0], "http://example.test:7000")
        self.assertEqual(candidate_base_urls("example.test", 9443)[0], "https://example.test:9443")


if __name__ == "__main__":
    unittest.main()
