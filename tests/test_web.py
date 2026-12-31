import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_scope
import rf_web

class ScopeTests(unittest.TestCase):
    def test_exact_origin_allowlist(self):
        scope = {"origins": ["https://staging.example.com"]}
        self.assertEqual(rf_scope.authorize_url("https://staging.example.com/login", scope), "https://staging.example.com/login")
        for url in ("https://example.com/", "https://evil.staging.example.com/", "http://staging.example.com/", "https://staging.example.com:8443/"):
            with self.assertRaises(ValueError):
                rf_scope.authorize_url(url, scope)
        with self.assertRaises(ValueError):
            rf_scope.authorize_url("https://staging.example.com/?token=secret", scope)
        with self.assertRaises(ValueError):
            rf_scope.authorize_url("https://[broken/", scope)

    def test_scope_file_validation(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "scope.json"
            path.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"], "max_requests": 4, "timeout_seconds": 8}))
            self.assertEqual(rf_scope.load_scope(path)["max_requests"], 4)
            path.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com/path"]}))
            with self.assertRaises(ValueError):
                rf_scope.load_scope(path)
            path.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"], "max_pages": True}))
            with self.assertRaises(ValueError):
                rf_scope.load_scope(path)
            path.write_text(json.dumps({"schema_version": 1, "origins": [123]}))
            with self.assertRaises(ValueError):
                rf_scope.load_scope(path)

    def test_web_baseline_is_bounded_and_persisted(self):
        with tempfile.TemporaryDirectory() as td:
            scope_path = Path(td) / "scope.json"
            scope_path.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"], "max_requests": 2, "timeout_seconds": 5}))
            response = {
                "status": 200,
                "headers": {"content-type": "text/html", "server": "nginx", "content-security-policy": "default-src 'self'"},
                "body": "<html><title>Staging portal</title></html>",
                "body_bytes": 44,
                "truncated": False,
                "cookie_flags": [{"index": 1, "secure": False, "httponly": False, "samesite": False}]
            }
            with patch.object(rf_web, "_fetch", return_value=response) as fetch:
                result = rf_web.run_web("https://staging.example.com/", scope_path, Path(td) / "out")
            self.assertEqual(result["requests_sent"], 2)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(result["checks"][0]["title"], "Staging portal")
            self.assertTrue(any("Cookie 1 missing attributes" in item["title"] for item in result["observations"]))
            self.assertTrue(any("Server header disclosed" in item["title"] for item in result["observations"]))
            self.assertIn("web.json", [p.name for p in (Path(td) / "out").iterdir()])
            self.assertIn("Staging portal", (Path(td) / "out/web.md").read_text())

    def test_redirects_are_not_followed(self):
        handler = rf_web._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://outside.example/"))

    def test_web_rejects_out_of_scope_before_request(self):
        with tempfile.TemporaryDirectory() as td:
            scope_path = Path(td) / "scope.json"
            scope_path.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"]}))
            with patch.object(rf_web, "_fetch") as fetch:
                with self.assertRaises(ValueError):
                    rf_web.run_web("https://outside.example.com/", scope_path, Path(td) / "out")
                fetch.assert_not_called()

if __name__ == "__main__":
    unittest.main()
