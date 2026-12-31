import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_tls
import rf_network

class FakeSocket:
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False

class FakeTLS(FakeSocket):
    def getpeercert(self):
        return {
            "subject": ((("commonName", "staging.example.com"),),),
            "issuer": ((("commonName", "Example CA"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2030 GMT",
            "subjectAltName": (("DNS", "staging.example.com"),)
        }
    def version(self):
        return "TLSv1.3"
    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

class FakeContext:
    def wrap_socket(self, raw, server_hostname):
        return FakeTLS()

class TLSNetworkTests(unittest.TestCase):
    def test_tls_uses_verified_context_and_persists_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"]}))
            with patch.object(rf_tls.ssl, "create_default_context", return_value=FakeContext()), \
                 patch.object(rf_tls.socket, "create_connection", return_value=FakeSocket()):
                result = rf_tls.run_tls("https://staging.example.com/", scope, Path(td) / "out")
            self.assertEqual(result["verification"], "passed")
            self.assertEqual(result["session"]["tls_version"], "TLSv1.3")
            self.assertTrue((Path(td) / "out/tls.json").exists())

    def test_tls_rejects_http_and_out_of_scope(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"]}))
            with self.assertRaises(ValueError):
                rf_tls.run_tls("http://staging.example.com/", scope, Path(td) / "out")
            with self.assertRaises(ValueError):
                rf_tls.run_tls("https://outside.example.com/", scope, Path(td) / "out")

    def test_network_checks_only_explicit_pairs(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({
                "schema_version": 1, "origins": ["https://staging.example.com"],
                "network_addresses": ["203.0.113.10"], "network_ports": [443, 8443],
                "network_timeout_seconds": 1
            }))
            with patch.object(rf_network.socket, "create_connection", side_effect=[FakeSocket(), ConnectionRefusedError()]) as connect:
                result = rf_network.run_network("https://staging.example.com/", scope, Path(td) / "out")
            self.assertEqual(connect.call_count, 2)
            self.assertEqual([row["state"] for row in result["results"]], ["open", "closed"])
            self.assertTrue((Path(td) / "out/network.json").exists())

    def test_network_requires_explicit_addresses_and_ports(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "origins": ["https://staging.example.com"]}))
            with patch.object(rf_network.socket, "create_connection") as connect:
                with self.assertRaises(ValueError):
                    rf_network.run_network("https://staging.example.com/", scope, Path(td) / "out")
                connect.assert_not_called()

if __name__ == "__main__":
    unittest.main()
