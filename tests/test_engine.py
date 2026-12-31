import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_recon
import rf_tools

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

if __name__ == "__main__":
    unittest.main()
