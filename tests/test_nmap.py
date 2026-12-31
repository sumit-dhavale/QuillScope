import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import rf_nmap

XML = """<?xml version="1.0"?>
<nmaprun>
 <host><address addr="203.0.113.10" addrtype="ipv4"/>
  <ports><port protocol="tcp" portid="443"><state state="open"/>
   <service name="https" product="nginx" version="1.27"/>
  </port></ports>
 </host>
</nmaprun>"""

class NmapTests(unittest.TestCase):
    def test_runs_only_explicit_addresses_and_ports(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({
                "schema_version": 1, "origins": ["https://staging.example.com"],
                "network_addresses": ["203.0.113.10"], "network_ports": [443, 8443]
            }))
            with patch.object(rf_nmap.shutil, "which", return_value="/usr/bin/nmap"), \
                 patch.object(rf_nmap.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=XML, stderr="")) as run:
                result = rf_nmap.run_nmap("https://staging.example.com/", scope, Path(td) / "out")
            command = run.call_args.args[0]
            self.assertIn("-sT", command)
            self.assertIn("-sV", command)
            self.assertIn("443,8443", command)
            self.assertIn("203.0.113.10", command)
            self.assertNotIn("--script", command)
            self.assertEqual(result["services"][0]["service"], "https")
            self.assertTrue((Path(td) / "out/nmap.json").exists())

    def test_missing_nmap_is_recorded_without_execution(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({
                "schema_version": 1, "origins": ["https://staging.example.com"],
                "network_addresses": ["203.0.113.10"], "network_ports": [443]
            }))
            with patch.object(rf_nmap.shutil, "which", return_value=None), patch.object(rf_nmap.subprocess, "run") as run:
                result = rf_nmap.run_nmap("https://staging.example.com/", scope, Path(td) / "out")
            self.assertEqual(result["status"], "unavailable")
            run.assert_not_called()

    def test_rejects_out_of_scope_target(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({
                "schema_version": 1, "origins": ["https://staging.example.com"],
                "network_addresses": ["203.0.113.10"], "network_ports": [443]
            }))
            with patch.object(rf_nmap.shutil, "which", return_value="/usr/bin/nmap"), patch.object(rf_nmap.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    rf_nmap.run_nmap("https://outside.example.com/", scope, Path(td) / "out")
                run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
