import json
import tempfile
import unittest
from pathlib import Path
import subprocess
from unittest.mock import patch
import rf_extended


class ExtendedAdapterTests(unittest.TestCase):
    def _scope(self, folder):
        path = Path(folder) / "scope.json"
        path.write_text(json.dumps({
            "schema_version": 1,
            "origins": ["https://staging.example.com"],
            "max_depth": 2,
            "timeout_seconds": 5,
            "network_addresses": ["192.0.2.10"],
            "network_ports": [443],
        }))
        return path

    def test_dnsx_writes_structured_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.object(rf_extended, "_run") as run:
                run.return_value.stdout = "staging.example.com A 192.0.2.10\\n"
                result = rf_extended.run_dnsx("staging.example.com", td)
            self.assertEqual(result["record_count"], 1)
            self.assertTrue((Path(td) / "dnsx.json").is_file())

    def test_httpx_rejects_out_of_scope_before_execution(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            with patch.object(rf_extended, "_run") as run:
                with self.assertRaises(ValueError):
                    rf_extended.run_httpx("https://outside.example/", scope, Path(td) / "out")
                run.assert_not_called()

    def test_naabu_requires_explicit_network_scope(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            with patch.object(rf_extended, "_run") as run:
                run.return_value = subprocess.CompletedProcess(["naabu"], 0, "192.0.2.10:443\\n", "")
                result = rf_extended.run_naabu("https://staging.example.com/", scope, Path(td) / "out")
            self.assertEqual(result["scope_ports"], [443])
            run.assert_called_once()

    def test_ffuf_requires_local_wordlist(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            with self.assertRaises(ValueError):
                rf_extended.run_ffuf("https://staging.example.com/", None, scope, Path(td) / "out")

    def test_external_api_credentials_are_required(self):
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ValueError):
                rf_extended.run_shodan("https://staging.example.com/", tempfile.gettempdir())
            with self.assertRaises(ValueError):
                rf_extended.run_censys("https://staging.example.com/", tempfile.gettempdir())


if __name__ == "__main__":
    unittest.main()
