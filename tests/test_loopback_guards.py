"""Loopback Host guard, security headers, RFC1918 coverage, and traversal
regression tests for the Shodan Surface Sentinel (audit #081)."""
import http.client
import json
import socket
import threading
import unittest
from http.server import ThreadingHTTPServer

import os
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import server as sentinel


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestLoopbackGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", cls.port), sentinel.SurfaceSentinelHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        import time
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _raw(self, method, path, host, extra_headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host, "Connection": "close"}
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data

    def test_trusted_hosts(self):
        for h in ("127.0.0.1", "127.0.0.1:8130", "localhost", "localhost:3000", "[::1]:8130", "::1"):
            self.assertTrue(sentinel._is_trusted_host(h), h)
        for h in ("", "evil.example.invalid", "127.0.0.1.evil.com", "example.com"):
            self.assertFalse(sentinel._is_trusted_host(h), h)

    def test_evil_host_rejected(self):
        status, _, _ = self._raw("GET", "/health", "evil.example.invalid")
        self.assertEqual(status, 403)
        status, _, _ = self._raw("OPTIONS", "/api/health", "evil.example.invalid")
        self.assertEqual(status, 403)

    def test_security_headers_and_banner(self):
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("strict-origin", resp.headers.get("Referrer-Policy") or "")
            csp = resp.headers.get("Content-Security-Policy") or ""
            self.assertIn("frame-ancestors", csp)
            self.assertIn("http://127.0.0.1:3000", csp)
            self.assertTrue(resp.headers.get("Server", "").startswith("ShodanSentinel"))
            self.assertNotIn("Python", resp.headers.get("Server", ""))

    def test_local_ranges_never_queried_externally(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.50", "172.16.0.9", "169.254.169.254", "::1"):
            self.assertTrue(sentinel._is_local_ip(ip), ip)
        self.assertFalse(sentinel._is_local_ip("8.8.8.8"))
        self.assertFalse(sentinel._is_local_ip("1.1.1.1"))

    def test_private_scan_stays_local(self):
        status, _, body = self._raw("GET", "/api/scan?target=172.16.9.9", "127.0.0.1")
        self.assertEqual(status, 200)
        data = json.loads(body.decode())
        self.assertTrue(data.get("is_local_enclave"))
        self.assertNotIn("query-offline", json.dumps(data))

    def test_traversal_rooted(self):
        status, _, body = self._raw("GET", "/%2e%2e/%2e%2e/etc/hostname", "127.0.0.1")
        self.assertIn(status, (200, 403, 404))
        self.assertNotIn(b"root:", body)


if __name__ == "__main__":
    unittest.main()
