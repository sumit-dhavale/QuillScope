import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_crawl

class CrawlTests(unittest.TestCase):
    def test_crawl_is_bounded_same_origin_and_redacts_query_values(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({
                "schema_version": 1,
                "origins": ["https://staging.example.com"],
                "max_pages": 3,
                "max_js_files": 2,
                "max_depth": 2,
                "timeout_seconds": 5
            }))
            html = """<html><a href="/about">About</a>
            <a href="/account?id=123&token=secret">Account</a>
            <a href="https://outside.example/path">External</a>
            <script src="/assets/app.js"></script>
            <script>fetch('/api/inline?key=private')</script>
            <form action="/api/login" method="post"><input name="username"><input name="password"></form></html>"""
            def fake_fetch(url, timeout):
                if url.endswith("/assets/app.js"):
                    return {"status": 200, "headers": {"content-type": "application/javascript"}, "body": "fetch('/api/profile?session=secret')", "body_bytes": 38, "truncated": False}
                if url.endswith("/about"):
                    return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html><title>About</title></html>", "body_bytes": 33, "truncated": False}
                return {"status": 200, "headers": {"content-type": "text/html"}, "body": html, "body_bytes": len(html), "truncated": False}
            with patch.object(rf_crawl, "_fetch", side_effect=fake_fetch) as fetch:
                result = rf_crawl.run_crawl("https://staging.example.com/", scope, Path(td) / "out")
            urls = [call.args[0] for call in fetch.call_args_list]
            self.assertNotIn("https://staging.example.com/account?id=123&token=secret", urls)
            self.assertNotIn("https://outside.example/path", urls)
            self.assertIn("https://staging.example.com/assets/app.js", urls)
            endpoints = {row["url"]: row["query_parameter_names"] for row in result["endpoints"]}
            self.assertEqual(endpoints["https://staging.example.com/account"], ["id", "token"])
            self.assertEqual(endpoints["https://staging.example.com/api/profile"], ["session"])
            self.assertEqual(endpoints["https://staging.example.com/api/inline"], ["key"])
            self.assertEqual(result["forms"][0]["fields"], ["password", "username"])
            self.assertTrue((Path(td) / "out/crawl.json").exists())
            self.assertNotIn("secret", (Path(td) / "out/crawl.json").read_text())

    def test_out_of_scope_target_is_rejected_before_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"]}))
            with patch.object(rf_crawl, "_fetch") as fetch:
                with self.assertRaises(ValueError):
                    rf_crawl.run_crawl("https://outside.example.com/", scope, Path(td) / "out")
                fetch.assert_not_called()

if __name__ == "__main__":
    unittest.main()
