import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_recon
import rf_tools
import subprocess

class ReconTests(unittest.TestCase):
    def test_target_validation(self):
        self.assertEqual(rf_recon.normalize_domain("Example.COM."), "example.com")
        for value in ["https://example.com", "localhost", "example.com/path", "-bad.example"]:
            with self.assertRaises(ValueError):
                rf_recon.normalize_domain(value)

    def test_passive_aggregation_and_persistence(self):
        def command(binary, args, timeout=120):
            if binary == "subfinder":
                return ["www.example.com", "api.example.com", "outside.test"], None
            if binary == "assetfinder":
                return ["api.example.com"], None
            if binary == "amass":
                return [], "amass: not installed"
            return [], None
        with tempfile.TemporaryDirectory() as td, \
             patch.object(rf_recon, "_command", side_effect=command), \
             patch.object(rf_recon, "_crtsh", return_value=(["*.shop.example.com", "bad.test"], None)), \
             patch.object(rf_recon, "_dns", side_effect=lambda h: {"hostname": h, "addresses": [], "error": None}):
            result = rf_recon.run_passive("example.com", Path(td))
            self.assertEqual(result["subdomains"], ["api.example.com", "example.com", "shop.example.com", "www.example.com"])
            self.assertIn("amass", result["errors"])
            self.assertTrue((Path(td) / "raw/subfinder.txt").exists())
            saved = json.loads((Path(td) / "recon.json").read_text())
            self.assertEqual(saved["target"], "example.com")

    def test_tool_missing(self):
        with patch("rf_tools.shutil.which", return_value=None):
            record = rf_tools.inspect_tool("nmap", "nmap", ["--version"])
        self.assertFalse(record.available)
        self.assertIsNotNone(record.error)

    def test_installed_zipapp_has_recon_modules(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            env = dict(__import__("os").environ, HOME=td)
            subprocess.run(["sh", str(root / "install.sh")], cwd=root, env=env, check=True)
            cli = Path(td) / ".local/bin/reconforge"
            result = subprocess.run([str(cli), "--list-modules"], text=True, capture_output=True, check=True)
            self.assertIn("passive", result.stdout)
            self.assertIn("web", result.stdout)
            self.assertIn("crawl", result.stdout)
            self.assertIn("assessment", result.stdout)
            result = subprocess.run([str(cli), "--check-tools"], text=True, capture_output=True, check=True)
            self.assertIn("subfinder", result.stdout)
            invalid = subprocess.run([str(cli), "-t", "https://example.com"], text=True, capture_output=True)
            self.assertNotEqual(invalid.returncode, 0)
            missing_scope = subprocess.run([str(cli), "--web", "-t", "https://example.com"], text=True, capture_output=True)
            self.assertNotEqual(missing_scope.returncode, 0)
            missing_crawl_scope = subprocess.run([str(cli), "--crawl", "-t", "https://example.com"], text=True, capture_output=True)
            self.assertNotEqual(missing_crawl_scope.returncode, 0)
            report_dir = Path(td) / "sample-assessment"
            report_dir.mkdir()
            (report_dir / "web.json").write_text(json.dumps({"target": "https://staging.example.com/", "checks": [], "observations": []}))
            built = subprocess.run([str(cli), "--assessment-report", str(report_dir)], text=True, capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            self.assertTrue((report_dir / "assessment.md").exists())

if __name__ == "__main__":
    unittest.main()
