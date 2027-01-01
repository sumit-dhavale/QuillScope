import subprocess
import unittest
from unittest.mock import patch

import rf_tools


class ToolHealthTests(unittest.TestCase):
    @patch("rf_tools.shutil.which", return_value=None)
    def test_missing_binary_is_unavailable(self, _which):
        result = rf_tools.inspect_tool("gau", "gau", ["--help"], ["-h"])
        self.assertFalse(result.available)
        self.assertEqual(result.status, "UNAVAILABLE")

    @patch("rf_tools._run_probe")
    @patch("rf_tools.shutil.which", return_value="/usr/bin/gau")
    def test_falls_back_to_help_when_version_probe_fails(self, _which, run):
        run.side_effect = [
            subprocess.CompletedProcess(["gau", "--version"], 2, "", "unknown flag"),
            subprocess.CompletedProcess(["gau", "-h"], 0, "Usage: gau [flags]", ""),
        ]
        result = rf_tools.inspect_tool("gau", "gau", ["--version"], ["-h"])
        self.assertTrue(result.available)
        self.assertEqual(result.status, "AVAILABLE")
        self.assertEqual(run.call_count, 2)

    @patch("rf_tools._run_probe")
    @patch("rf_tools.shutil.which", return_value="/usr/bin/nuclei")
    def test_compatibility_warning_is_not_marked_unavailable(self, _which, run):
        run.return_value = subprocess.CompletedProcess(
            ["nuclei", "-version"], 0, "v3.4.0", "WARNING: fallback to encoding/json"
        )
        result = rf_tools.inspect_tool("nuclei", "nuclei", ["-version"], ["-h"])
        self.assertTrue(result.available)
        self.assertEqual(result.status, "WARNING")
        self.assertIsNotNone(result.error)

    @patch("rf_tools._run_probe")
    @patch("rf_tools.shutil.which", return_value="/usr/bin/x8")
    def test_failed_version_and_help_probes_are_unavailable(self, _which, run):
        run.return_value = subprocess.CompletedProcess(["x8"], 2, "", "bad option")
        result = rf_tools.inspect_tool("x8", "x8", ["--version"], ["--help"])
        self.assertFalse(result.available)
        self.assertEqual(result.status, "UNAVAILABLE")

    def test_registry_includes_requested_tools(self):
        for name in ("waymore", "uro", "xnLinkFinder", "x8", "feroxbuster"):
            self.assertIn(name, rf_tools.TOOLS)

    @patch("rf_tools.inventory")
    def test_detection_and_integration_are_separate_states(self, inventory):
        inventory.return_value = [
            {"name": "subfinder", "available": True, "status": "AVAILABLE",
             "version": "v1", "path": "/usr/bin/subfinder", "error": None},
            {"name": "httpx", "available": True, "status": "AVAILABLE",
             "version": "v1", "path": "/usr/bin/httpx", "error": None},
        ]
        rows = rf_tools.integration_inventory({"subfinder"})
        subfinder = next(row for row in rows if row["name"] == "subfinder")
        httpx = next(row for row in rows if row["name"] == "httpx")
        self.assertTrue(subfinder["detected"])
        self.assertTrue(subfinder["integrated"])
        self.assertTrue(subfinder["executed"])
        self.assertTrue(httpx["detected"])
        self.assertFalse(httpx["integrated"])
        self.assertFalse(httpx["executed"])


if __name__ == "__main__":
    unittest.main()
