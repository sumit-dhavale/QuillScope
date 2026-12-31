import json
import tempfile
import unittest
from pathlib import Path
import rf_report

class AssessmentReportTests(unittest.TestCase):
    def test_combines_matching_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "recon.json").write_text(json.dumps({"target": "staging.example.com", "subdomains": ["staging.example.com", "api.staging.example.com"], "errors": {}}))
            (root / "web.json").write_text(json.dumps({
                "target": "https://staging.example.com/",
                "checks": [{"url": "https://staging.example.com/", "status": 200}],
                "observations": [{"title": "CSP missing", "severity": "informational", "evidence": "Header absent", "remediation": "Review CSP", "url": "https://staging.example.com/"}]
            }))
            (root / "crawl.json").write_text(json.dumps({
                "target": "https://staging.example.com/",
                "pages": [{"url": "https://staging.example.com/"}],
                "javascript_files": [{"url": "https://staging.example.com/app.js"}],
                "endpoints": [{"url": "https://staging.example.com/api/me", "query_parameter_names": ["id"]}],
                "forms": [{"action": "https://staging.example.com/login", "method": "POST", "fields": ["user"]}]
            }))
            (root / "tls.json").write_text(json.dumps({"target": "https://staging.example.com/", "verification": "passed", "session": {"tls_version": "TLSv1.3"}, "certificate": {"not_after": "Jan 1 2030 GMT"}}))
            (root / "network.json").write_text(json.dumps({"target": "https://staging.example.com/", "attempts": 2, "results": [{"address": "203.0.113.10", "port": 443, "state": "open"}]}))
            (root / "nmap.json").write_text(json.dumps({"target": "https://staging.example.com/", "status": "completed", "services": [{"address": "203.0.113.10", "port": 443, "protocol": "tcp", "state": "open", "service": "https", "product": "nginx", "version": "1.27"}]}))
            result = rf_report.build_assessment(root)
            self.assertEqual(result["summary"]["endpoints"], 1)
            self.assertEqual(result["summary"]["automated_observations"], 1)
            self.assertEqual(result["summary"]["discovered_hostnames"], 2)
            self.assertEqual(result["summary"]["network_attempts"], 2)
            self.assertEqual(result["summary"]["tls_inspected"], 1)
            self.assertEqual(result["summary"]["nmap_services"], 1)
            self.assertTrue((root / "assessment.json").exists())
            self.assertTrue((root / "assessment.md").exists())
            self.assertTrue((root / "assessment.html").exists())

    def test_rejects_mixed_targets_and_empty_directory(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(ValueError):
                rf_report.build_assessment(root)
            (root / "web.json").write_text(json.dumps({"target": "https://one.example/"}))
            (root / "crawl.json").write_text(json.dumps({"target": "https://two.example/"}))
            with self.assertRaises(ValueError):
                rf_report.build_assessment(root)

if __name__ == "__main__":
    unittest.main()
