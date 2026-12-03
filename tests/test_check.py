"""Answer-checker contract tests with synthetic IDs and no model calls."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


WORKSPACE = Path(__file__).resolve().parents[1] / "submission_agent" / "workspace"


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, WORKSPACE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


logkit = load_module("check_test_logkit", "logkit.py")
with mock.patch.dict(sys.modules, {"logkit": logkit}):
    check = load_module("check_test_subject", "check.py")


class CheckTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pyrapi-check-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scene = "synthetic-scene"
        self.path = self.root / (self.scene + ".json")
        self.ids = [f"pr-synthetic-{number:04d}" for number in range(401)]
        self.index = {
            rid: {"filepath": "data/HOST/ecar.json", "linenumber": number + 1}
            for number, rid in enumerate(self.ids)
        }
        for patcher in (
            mock.patch.object(check, "ANSWERS", self.root),
            mock.patch.object(logkit, "index", return_value=self.index),
            mock.patch.object(logkit, "drop_cache"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def validate(self, ids, tactics=None):
        doc = {"physical_id_set": ids, "ta_physical_ids": tactics or {}}
        self.path.write_text(json.dumps(doc), encoding="utf-8")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            valid = check.check_scene(self.scene)
        return valid, stdout.getvalue()

    def test_valid_answer_is_accepted(self):
        valid, output = self.validate(
            self.ids[:2], {"TA0002": self.ids[:1], "TA0007": self.ids[1:2]}
        )
        self.assertTrue(valid)
        self.assertIn("VALID records=2", output)
        self.assertNotIn("WARNING:", output)
        self.assertNotIn("ERROR:", output)

    def test_unhashable_physical_ids_are_invalid_without_raising(self):
        for invalid_id in ([], [self.ids[0]], {}, {"id": self.ids[0]}):
            with self.subTest(invalid_id=invalid_id):
                valid, output = self.validate([self.ids[0], invalid_id])
                self.assertFalse(valid)
                self.assertIn("INVALID records=1", output)
                self.assertIn("IDs not in this scene's index", output)

    def test_four_hundred_distinct_records_are_accepted(self):
        valid, output = self.validate(self.ids[:400])
        self.assertTrue(valid)
        self.assertIn("VALID records=400", output)
        self.assertNotIn("ERROR:", output)

    def test_four_hundred_one_distinct_records_are_rejected(self):
        valid, output = self.validate(self.ids)
        self.assertFalse(valid)
        self.assertIn("401 records exceeds the controller's 400-record limit", output)

    def test_duplicate_physical_ids_do_not_consume_distinct_record_limit(self):
        valid, output = self.validate(self.ids[:400] + self.ids[:1])
        self.assertTrue(valid)
        self.assertIn("VALID records=400", output)

    def test_unknown_physical_id_is_rejected(self):
        valid, output = self.validate([self.ids[0], "pr-unknown"])
        self.assertFalse(valid)
        self.assertIn("1 IDs not in this scene's index", output)

    def test_unknown_tactic_id_is_rejected(self):
        valid, output = self.validate(self.ids[:1], {"TA0002": ["pr-unknown"]})
        self.assertFalse(valid)
        self.assertIn("TA0002: 1 unknown IDs", output)

    def test_duplicate_tactic_ids_remain_accepted(self):
        tactics = {"TA0002": [self.ids[0], self.ids[0], self.ids[1]]}
        valid, output = self.validate(self.ids[:2], tactics)
        self.assertTrue(valid)
        self.assertNotIn("ERROR:", output)
        self.assertEqual(
            json.loads(self.path.read_text(encoding="utf-8"))["ta_physical_ids"],
            tactics,
        )

    def test_more_than_three_tactic_candidates_is_only_a_warning(self):
        valid, output = self.validate(
            self.ids[:3],
            {"TA0002": [self.ids[0], self.ids[0], self.ids[1], self.ids[2]]},
        )
        self.assertTrue(valid)
        self.assertIn("WARNING: TA0002: only the first 3 candidates are scored", output)
        self.assertNotIn("ERROR:", output)

    def test_indexed_tactic_id_outside_physical_set_is_only_a_warning(self):
        valid, output = self.validate(self.ids[:1], {"TA0002": self.ids[1:2]})
        self.assertTrue(valid)
        self.assertIn("WARNING: TA0002: evidence IDs missing from physical_id_set", output)
        self.assertNotIn("ERROR:", output)


if __name__ == "__main__":
    unittest.main()
