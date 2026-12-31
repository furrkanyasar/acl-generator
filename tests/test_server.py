"""
Automated Security & Compliance Tests for server.py
(Loopback Allowlist, Parser-Differential / Windows URI Scheme Protection, Headers, MIME, Method Lock, Anti-DNS-Rebinding)
"""

import http.client
import os
import tempfile
import threading
import unittest
from unittest import mock

import server


class HardenedServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.create_server("127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _request(self, path, method="GET", host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host if host is not None else f"127.0.0.1:{self.port}"}
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, hdrs, body

    def test_index_serves_with_security_headers_and_zero_tracking(self):
        status, hdrs, body = self._request("/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("server"), "ACL-Generator-Local")

        html = body.decode("utf-8")
        self.assertNotIn("googletagmanager.com", html)
        self.assertNotIn("google-analytics.com", html)
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertIn("Content-Security-Policy", html)

    def test_head_method_and_localhost_ipv6_hosts_allowed(self):
        for ok_host in (f"localhost:{self.port}", "localhost", f"[::1]:{self.port}", "[::1]"):
            with self.subTest(host=ok_host):
                status, _, body = self._request("/", method="HEAD", host=ok_host)
                self.assertEqual(status, 200)
                self.assertEqual(body, b"")

    def test_non_read_methods_blocked_405(self):
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
            with self.subTest(method=method):
                status, _, _ = self._request("/", method=method)
                self.assertEqual(status, 405)

    def test_js_module_served_with_text_javascript_mime(self):
        status, hdrs, body = self._request("/src/app.js")
        self.assertEqual(status, 200)
        self.assertTrue(
            hdrs.get("content-type", "").startswith("text/javascript"),
            f"Unexpected JS Content-Type: {hdrs.get('content-type')}",
        )
        self.assertIn(b"DOMContentLoaded", body)

    def test_css_served_cleanly(self):
        status, hdrs, _ = self._request("/src/styles.css")
        self.assertEqual(status, 200)
        self.assertTrue(hdrs.get("content-type", "").startswith("text/css"))

    def test_sensitive_files_git_and_windows_uri_scheme_bypass_blocked(self):
        blocked_paths = [
            "/.git/HEAD",
            "/.git/config",
            "/server.py",
            "/package.json",
            "/run_all_release_tests.js",
            "/test_runner_node.js",
            "/README.md",
            "/LICENSE",
            "/.gitignore",
            "/.env",
            "/src/",
            "/src",
            "/src/../server.py",
            "/src/%2e%2e/server.py",
            "/%2e%67%69%74/HEAD",
            "/tests/test_server.py",
            # MIGO-R-01 regressions: Windows single-letter URI scheme & parser-differential bypass attempts
            "a://server.py",
            "a://.git%2fHEAD",
            "a://package.json",
            "a://tests%2ftest_server.py",
            "//server.py",
            "/%5cserver.py",
            "/src/%5c..%5cserver.py",
        ]
        for path in blocked_paths:
            with self.subTest(path=path):
                status_get, _, _ = self._request(path, method="GET")
                status_head, _, _ = self._request(path, method="HEAD")
                self.assertEqual(status_get, 403, f"Expected 403 GET for {path}, got {status_get}")
                self.assertEqual(status_head, 403, f"Expected 403 HEAD for {path}, got {status_head}")

    def test_dns_rebinding_host_header_blocked(self):
        for bad_host in ("evil.example.com", "attacker.local:8000", "192.168.1.5:8000", ""):
            with self.subTest(host=bad_host):
                status, _, _ = self._request("/", host=bad_host)
                self.assertEqual(status, 403)

    def test_src_symlink_escape_and_non_allowlisted_extension_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            index_path = os.path.join(tmp, "index.html")
            src_dir = os.path.join(tmp, "src")
            os.makedirs(src_dir, exist_ok=True)
            ok_js = os.path.join(src_dir, "ok.js")
            bad_py = os.path.join(src_dir, "secret.py")
            root_py = os.path.join(tmp, "server.py")
            for path, content in (
                (index_path, "<!doctype html>"),
                (ok_js, "export const ok = 1;"),
                (bad_py, "print('secret')"),
                (root_py, "print('root')"),
            ):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)

            self.assertEqual(
                server.resolve_allowed_path("/src/ok.js", root_dir=tmp),
                os.path.realpath(ok_js),
            )
            self.assertIsNone(server.resolve_allowed_path("/src/secret.py", root_dir=tmp))

            # Deterministic symlink-escape simulation (works without OS symlink privileges):
            # /src/evil.js resolves via realpath to root server.py -> must be rejected by src_real + extension lock!
            real_realpath = os.path.realpath
            evil_js_path = os.path.join(tmp, "src", "evil.js")
            def fake_realpath(p):
                if os.path.normcase(os.path.abspath(p)) == os.path.normcase(os.path.abspath(evil_js_path)):
                    return real_realpath(root_py)
                return real_realpath(p)

            with mock.patch.object(server.os.path, "realpath", side_effect=fake_realpath):
                self.assertIsNone(server.resolve_allowed_path("/src/evil.js", root_dir=tmp))

            # Also verify a symlink at root index.html is rejected
            with mock.patch.object(server.os.path, "islink", return_value=True):
                self.assertIsNone(server.resolve_allowed_path("/", root_dir=tmp))


if __name__ == "__main__":
    unittest.main()
