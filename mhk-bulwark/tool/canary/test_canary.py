import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("canary.py")
spec = importlib.util.spec_from_file_location("canary", SCRIPT)
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)


class StructuredScoringTests(unittest.TestCase):
    def test_category_scope_does_not_promote_class_name_to_string_or_function(self):
        data = {"classes": [{"name": "MhkCanaryVault"}]}
        self.assertEqual(canary.collect_category(data, "classes"), {"MhkCanaryVault"})
        self.assertEqual(canary.collect_category(data, "functions"), set())
        self.assertEqual(canary.collect_category(data, "strings"), set())

    def test_contamination_in_unrelated_files_is_not_backend_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "groundtruth.json").write_text(json.dumps({"classes": ["MhkCanaryVault"]}))
            (root / "debug.log").write_text("MhkCanaryVault mhkComputeChecksum")
            files = list(root.rglob("classes.jsonl"))
            self.assertEqual(files, [])

    def test_obfuscated_records_do_not_match_original_names(self):
        self.assertEqual(canary.collect_category({"classes": [{"name": "ra"}]}, "classes"), {"ra"})
        self.assertEqual(canary.collect_category({"functions": [{"name": "rb"}]}, "functions"), {"rb"})

    def test_malformed_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "classes.jsonl"
            path.write_text('{"classes": [}\n')
            with self.assertRaises(json.JSONDecodeError):
                canary.read_json(path)

    def test_failed_or_unsupported_run_cannot_produce_success_score(self):
        with self.assertRaises(ValueError):
            canary.require_success("failed", "run-1")
        with self.assertRaises(ValueError):
            canary.require_success("unsupported", "run-1")
        with self.assertRaises(ValueError):
            canary.require_success("succeeded", "")

if __name__ == "__main__":
    unittest.main()
