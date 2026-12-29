import json
import os
import pathlib
import shutil
import subprocess
import unittest
from unittest import mock

os.environ["ADMIN_TOKEN"] = "test-token-please-change-123"
os.environ["HISTORY_FILE"] = "/tmp/sc_test_history.json"
os.environ["LISTS_FILE"] = "/tmp/sc_test_lists.json"

import app as web                                   # noqa: E402
from utils import analyzer, security, threat_feeds  # noqa: E402
from utils import heuristics as H                   # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
URLS = ["https://google.com", "http://paypa1-secure-login.xyz", "https://paypal.com.account-check.tk/login",
        "https://paypal-verify.vercel.app", "https://google.com@evil.com", "http://2130706433/",
        "https://example.com", "https://nbe-login.top", "https://xn--pypal-4ve.com", "https://goggle.com",
        "https://a.b.c.d.example.org:8443/setup.exe", "https://amazon.de", "https://pineapple.com",
        "https://sites.google.com/view/x", "evil.com\\@good.com"]


def score(url):
    t = H.parse_url(url)
    return 0 if H.is_trusted(t) else H.combine(p for _, p, _ in H.inspect(t))


class Heuristics(unittest.TestCase):
    def test_phishing_flagged(self):
        for u in URLS[1:3]:
            self.assertGreaterEqual(score(u), 75, u)
        for u in ("https://paypal-verify.vercel.app", "https://nbe-login.top", "https://google.com@evil.com"):
            self.assertGreaterEqual(score(u), 45, u)

    def test_benign_not_flagged(self):
        for u in ("https://google.com", "https://example.com", "https://amazon.de", "https://pineapple.com"):
            self.assertLess(score(u), 20, u)

    def test_hosting_platform_is_not_trusted(self):
        self.assertFalse(H.is_trusted(H.parse_url("https://anything.vercel.app")))
        self.assertFalse(H.is_trusted(H.parse_url("https://sites.google.com/x")))

    def test_secrets_redacted(self):
        self.assertNotIn("abc123", H.parse_url("https://x.com/r?token=abc123#frag").url)

    @unittest.skipUnless(shutil.which("node"), "node missing")
    def test_extension_engine_matches_server(self):
        js = ("import * as E from './extension/engine.js';import fs from 'fs';"
              "const R=JSON.parse(fs.readFileSync('extension/rules.json'));"
              f"console.log(JSON.stringify({json.dumps(URLS)}.map(u=>{{const t=E.parseUrl(u);"
              "return E.isTrusted(R,t)?0:E.combine(E.inspect(R,t).map(x=>x[1]))})))")
        out = subprocess.run(["node", "--input-type=module", "-e", js], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(out.stdout), [score(u) for u in URLS])


class Security(unittest.TestCase):
    def test_private_addresses_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "::1", "::ffff:127.0.0.1", "100.64.0.1"):
            self.assertFalse(security.is_public_ip(ip), ip)
        for url in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://2130706433/"):
            with self.assertRaises(security.BlockedAddress):
                security.safe_get(url)

    def test_redirect_to_internal_blocked(self):
        r = mock.MagicMock(is_redirect=True, headers={"location": "http://127.0.0.1:8080/x"})
        r.__enter__.return_value = r
        real = security.requests.Session.get

        def fake(self, url, **kw):
            return r if "example.com" in url else real(self, url, **kw)
        real_dns = security.socket.getaddrinfo

        def dns(host, *a, **k):
            return real_dns("93.184.216.34" if host == "example.com" else host, *a, **k)
        with mock.patch.object(security.requests.Session, "get", fake), \
                mock.patch.object(security.socket, "getaddrinfo", dns):
            with self.assertRaises(security.BlockedAddress):
                security.safe_get("http://example.com/")


class Rebinding(unittest.TestCase):
    def test_guard_checks_real_peer(self):
        import socket
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen()
        self.addCleanup(server.close)
        port = server.getsockname()[1]
        with mock.patch.object(security, "resolve_public", lambda h: "8.8.8.8"), \
                mock.patch.object(security, "SAFE_PORTS", {port}):
            with self.assertRaises(security.BlockedAddress):     # DNS "lied", peer is loopback
                security.safe_get(f"http://127.0.0.1:{port}/")


class Api(unittest.TestCase):
    def setUp(self):
        web.limiter._hits.clear()
        analyzer.clear_cache()
        patches = [mock.patch.object(threat_feeds, "_ensure", lambda: None),
                   mock.patch.object(analyzer, "_run_sources", lambda t, submit: [])]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.c = web.app.test_client()
        self.auth = {"X-Admin-Token": os.environ["ADMIN_TOKEN"]}

    def test_analyze(self):
        d = self.c.post("/api/analyze", json={"url": "http://paypa1-secure-login.xyz"}).get_json()
        self.assertEqual(d["risk_level"], "critical")
        self.assertTrue(d["reasons"] and d["report_id"])
        self.assertEqual(self.c.get("/r/" + d["report_id"]).status_code, 200)

    def test_bad_input(self):
        for body in ({}, {"url": "javascript:alert(1)"}, {"url": 5}, [1]):
            self.assertEqual(self.c.post("/api/analyze", json=body).status_code, 400, body)

    def test_history_is_private(self):
        self.assertEqual(self.c.get("/api/history").status_code, 401)
        self.assertEqual(self.c.get("/api/history?token=" + os.environ["ADMIN_TOKEN"]).status_code, 401)
        self.assertEqual(self.c.get("/api/history", headers=self.auth).status_code, 200)

    def test_admin_bruteforce_limited(self):
        codes = [self.c.get("/api/history", headers={"X-Admin-Token": "x"}).status_code for _ in range(12)]
        self.assertEqual(codes[-1], 429)

    def test_admin_blacklist_applies_to_subdomains(self):
        self.c.post("/api/admin/blacklist", json={"domain": "bad-site.org"}, headers=self.auth)
        d = self.c.post("/api/analyze", json={"url": "https://x.bad-site.org:444/"}).get_json()
        self.assertEqual(d["risk_score"], 100)
        self.c.delete("/api/admin/blacklist", json={"domain": "bad-site.org"}, headers=self.auth)

    def test_pages_and_headers(self):
        for path in ("/", "/bulk", "/protect", "/threats", "/report-url", "/docs", "/admin", "/sw.js",
                     "/static/downloads/secucode-extension.zip", "/r/none"):
            r = self.c.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
            r.close()
        self.assertNotIn("Access-Control-Allow-Origin", self.c.get("/api/history").headers)
        self.assertNotIn("<script>", self.c.get("/api/badge?domain=<script>").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
