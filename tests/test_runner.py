import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_runner


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.toolchain_patch = patch.object(
            rf_runner.rf_tools, "integration_inventory", return_value=[]
        )
        self.toolchain_patch.start()

    def tearDown(self):
        self.toolchain_patch.stop()

    def _scope(self, folder):
        path = Path(folder) / "scope.json"
        path.write_text('{"schema_version":1,"origins":["https://staging.example.com"]}')
        return path

    def test_default_run_is_passive_and_builds_report(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            with patch.object(rf_runner.rf_recon, "run_passive", return_value={}), \
                 patch.object(rf_runner.rf_discovery, "run_waymore", return_value={}), \
                 patch.object(rf_runner.rf_report, "build_assessment", return_value={} ) as report:
                result = rf_runner.run_assessment(
                    "https://staging.example.com/", scope, Path(td) / "out"
                )
            self.assertFalse(result["active_mode"])
            self.assertEqual(result["modules"][0]["module"], "passive_recon")
            self.assertTrue(result["report_generated"])
            report.assert_called_once()

    def test_active_run_calls_bounded_modules_and_skips_x8_without_wordlist(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            patches = [
                patch.object(rf_runner.rf_recon, "run_passive", return_value={}),
                patch.object(rf_runner.rf_discovery, "run_waymore", return_value={}),
                patch.object(rf_runner.rf_web, "run_web", return_value={}),
                patch.object(rf_runner.rf_crawl, "run_crawl", return_value={}),
                patch.object(rf_runner.rf_tls, "run_tls", return_value={}),
                patch.object(rf_runner.rf_discovery, "run_feroxbuster", return_value={}),
                patch.object(rf_runner.rf_report, "build_assessment", return_value={}),
            ]
            with patches[0], patches[1], patches[2] as web, patches[3] as crawl, \
                 patches[4] as tls, patches[5] as ferox, patches[6]:
                result = rf_runner.run_assessment(
                    "https://staging.example.com/", scope, Path(td) / "out", active=True
                )
            web.assert_called_once()
            crawl.assert_called_once()
            tls.assert_called_once()
            ferox.assert_called_once()
            x8 = next(item for item in result["modules"] if item["module"] == "x8")
            self.assertEqual(x8["status"], "skipped")

    def test_scope_is_derived_when_omitted(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "out"
            with patch.object(rf_runner.rf_recon, "run_passive", return_value={}), \
                 patch.object(rf_runner.rf_discovery, "run_waymore", return_value={}), \
                 patch.object(rf_runner.rf_report, "build_assessment", return_value={}):
                result = rf_runner.run_assessment(
                    "https://staging.example.com/path", None, output
                )
            generated = json.loads((output / "scope.json").read_text())
            self.assertEqual(generated["schema_version"], 1)
            self.assertEqual(generated["origins"], ["https://staging.example.com"])
            self.assertFalse(result["active_mode"])

    def test_out_of_scope_target_rejected_before_any_module(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            with patch.object(rf_runner.rf_recon, "run_passive") as passive:
                with self.assertRaises(ValueError):
                    rf_runner.run_assessment(
                        "https://outside.example/", scope, Path(td) / "out"
                    )
                passive.assert_not_called()


if __name__ == "__main__":
    unittest.main()
