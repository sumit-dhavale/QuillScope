import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import rf_discovery


class DiscoveryAdapterTests(unittest.TestCase):
    def _scope(self, folder):
        path = Path(folder) / "scope.json"
        path.write_text(json.dumps({
            "schema_version": 1,
            "origins": ["https://staging.example.com"],
            "max_depth": 2,
            "timeout_seconds": 5,
        }))
        return path

    def test_waymore_filters_other_origins_and_drops_query_values(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            out = Path(td) / "out"
            raw = out / "waymore-raw.txt"
            def fake_run(binary, args, timeout, stdin=None):
                out.mkdir(exist_ok=True)
                raw.write_text(
                    "https://staging.example.com/a?token=secret\n"
                    "https://outside.example/x\n"
                    "http://staging.example.com/other\n"
                )
                class Result:
                    stdout = ""
                return Result()
            with patch.object(rf_discovery, "_run", side_effect=fake_run):
                result = rf_discovery.run_waymore("staging.example.com", scope, out)
            self.assertEqual(result["urls"], ["https://staging.example.com/a"])
            self.assertNotIn("secret", (out / "waymore.json").read_text())

    def test_uro_filters_out_of_scope_input_before_tool(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            source = Path(td) / "urls.txt"
            source.write_text(
                "https://staging.example.com/a?token=secret\n"
                "https://evil.example/a\n"
            )
            with patch.object(rf_discovery, "_run") as run:
                run.return_value.stdout = "https://staging.example.com/a\n"
                result = rf_discovery.run_uro(source, scope, Path(td) / "out")
            self.assertEqual(result["urls"], ["https://staging.example.com/a"])
            self.assertIn("https://staging.example.com/a", run.call_args.kwargs["stdin"])
            self.assertNotIn("evil.example", run.call_args.kwargs["stdin"])
            self.assertNotIn("secret", run.call_args.kwargs["stdin"])

    def test_x8_rejects_out_of_scope_before_execution(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            wordlist = Path(td) / "params.txt"
            wordlist.write_text("debug\nadmin\n")
            with patch.object(rf_discovery, "_run") as run:
                with self.assertRaises(ValueError):
                    rf_discovery.run_x8(
                        "https://outside.example/", wordlist, scope, Path(td) / "out"
                    )
                run.assert_not_called()

    def test_x8_caps_wordlist_and_uses_single_worker(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            wordlist = Path(td) / "params.txt"
            wordlist.write_text("\n".join(f"p{i}" for i in range(150)))
            with patch.object(rf_discovery, "_run") as run:
                run.return_value.stdout = "No parameters found"
                result = rf_discovery.run_x8(
                    "https://staging.example.com/", wordlist, scope, Path(td) / "out"
                )
            self.assertEqual(result["wordlist_entries"], 100)
            args = run.call_args.args[1]
            self.assertEqual(args[args.index("-c") + 1], "1")
            self.assertEqual(args[args.index("-W") + 1], "1")
            self.assertNotIn("--follow-redirects", args)

    def test_x8_creates_output_directory_before_launch(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            wordlist = Path(td) / "params.txt"
            wordlist.write_text("debug\\nadmin\\n")
            out = Path(td) / "new-output"
            def fake_run(binary, args, timeout, stdin=None):
                self.assertTrue(out.is_dir())
                class Result:
                    stdout = "No parameters found"
                return Result()
            with patch.object(rf_discovery, "_run", side_effect=fake_run):
                result = rf_discovery.run_x8(
                    "https://staging.example.com/", wordlist, scope, out
                )
            self.assertTrue((out / "x8.json").is_file())
            self.assertEqual(result["wordlist_entries"], 2)

    def test_feroxbuster_rejects_out_of_scope_before_execution(self):
        with tempfile.TemporaryDirectory() as td:
            scope = self._scope(td)
            with patch.object(rf_discovery, "_run") as run:
                with self.assertRaises(ValueError):
                    rf_discovery.run_feroxbuster(
                        "https://outside.example/", scope, Path(td) / "out"
                    )
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
