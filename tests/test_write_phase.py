"""Tests for the collection/write two-phase logic."""
import json
import tempfile
import unittest
from pathlib import Path

from submission_agent import session


def answer_doc(ids=3):
    ids = [f"pr-{i:04d}" for i in range(ids)]
    return {"physical_id_set": ids, "ta_physical_ids": {"TA0002": ids[:1]}}


class PlanWritePhaseTests(unittest.TestCase):
    def test_disabled_when_write_budget_is_zero(self):
        self.assertEqual(session.plan_write_phase(None, "ok", 5.5, 0.0, 30.0),
                         (False, 0.0, "disabled"))

    def test_skips_when_collection_finished_and_answer_valid(self):
        self.assertEqual(session.plan_write_phase(None, "ok", 5.5, 1.5, 30.0),
                         (False, 0.0, "answer already valid"))
        self.assertEqual(session.plan_write_phase(None, "warn", 5.5, 1.5, 30.0),
                         (False, 0.0, "answer already valid"))

    def test_runs_when_required_note_is_missing(self):
        self.assertEqual(session.plan_write_phase(None, "ok", 5.5, 1.5, 30.0, missing=True),
                         (True, 1.5, "forced (missing note)"))
        self.assertEqual(session.plan_write_phase("time", "ok", 5.5, 1.5, 30.0, missing=True),
                         (True, 1.5, "forced (missing note)"))

    def test_missing_note_still_respects_budget_and_deadline(self):
        self.assertEqual(session.plan_write_phase(None, "ok", 0.6, 1.5, 30.0, missing=True),
                         (False, 0.0, "no budget"))
        self.assertEqual(session.plan_write_phase(None, "ok", 5.5, 1.5, 0.5, missing=True),
                         (False, 0.0, "no time left"))

    def test_runs_when_collection_timed_out_even_with_valid_answer(self):
        self.assertEqual(session.plan_write_phase("time", "ok", 5.5, 1.5, 30.0),
                         (True, 1.5, "forced"))

    def test_runs_when_answer_missing_or_invalid_after_clean_exit(self):
        for state in ("missing", "invalid"):
            self.assertEqual(session.plan_write_phase(None, state, 5.5, 1.5, 30.0),
                             (True, 1.5, "forced"), state)

    def test_budget_never_exceeds_the_scaled_pass_minutes(self):
        self.assertEqual(session.plan_write_phase("time", "missing", 2.0, 1.5, 30.0)[1], 1.5)
        self.assertEqual(session.plan_write_phase("time", "missing", 1.2, 1.5, 30.0)[1], 0.7)
        self.assertEqual(session.plan_write_phase("time", "missing", 0.6, 1.5, 30.0),
                         (False, 0.0, "no budget"))

    def test_skips_when_global_deadline_is_close(self):
        self.assertEqual(session.plan_write_phase("time", "missing", 5.5, 1.5, 0.5),
                         (False, 0.0, "no time left"))

    def test_budget_is_capped_by_remaining_global_time(self):
        self.assertAlmostEqual(session.plan_write_phase("time", "missing", 5.5, 1.5, 0.9)[1], 0.9)


class AnswerStateTests(unittest.TestCase):
    def write(self, doc):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        tmp.write(json.dumps(doc) if not isinstance(doc, str) else doc)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink, missing_ok=True)
        return Path(tmp.name)

    def test_ok(self):
        self.assertEqual(session._answer_state(self.write(answer_doc()))[0], "ok")

    def test_missing(self):
        self.assertEqual(session._answer_state(Path(tempfile.gettempdir()) / "nope.json")[0], "missing")

    def test_invalid_json(self):
        self.assertEqual(session._answer_state(self.write("{not json"))[0], "invalid")

    def test_invalid_shapes(self):
        self.assertEqual(session._answer_state(self.write({"physical_id_set": []}))[0], "invalid")
        self.assertEqual(session._answer_state(
            self.write({"physical_id_set": ["a"], "ta_physical_ids": {"BAD": ["a"]}}))[0], "invalid")
        self.assertEqual(session._answer_state(
            self.write({"physical_id_set": ["a"], "ta_physical_ids": {"TA0002": []}}))[0], "invalid")


class SettleWritePhaseTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in self.dir.glob("*")])
        self.answer = self.dir / "A1.json"
        self.backup = self.dir / "A1.json.bak"

    def test_valid_new_answer_wins_and_backup_is_removed(self):
        self.backup.write_text(json.dumps(answer_doc(1)), encoding="utf-8")
        self.answer.write_text(json.dumps(answer_doc(5)), encoding="utf-8")
        state, restored = session.settle_write_phase(self.answer, self.backup)
        self.assertEqual(state, "ok")
        self.assertFalse(restored)
        self.assertFalse(self.backup.exists())

    def test_invalid_new_answer_restores_backup(self):
        self.backup.write_text(json.dumps(answer_doc(1)), encoding="utf-8")
        self.answer.write_text("{broken", encoding="utf-8")
        state, restored = session.settle_write_phase(self.answer, self.backup)
        self.assertEqual(state, "invalid")
        self.assertTrue(restored)
        self.assertEqual(json.loads(self.answer.read_text(encoding="utf-8")), answer_doc(1))

    def test_missing_new_answer_restores_backup(self):
        self.backup.write_text(json.dumps(answer_doc(1)), encoding="utf-8")
        state, restored = session.settle_write_phase(self.answer, self.backup)
        self.assertEqual(state, "missing")
        self.assertTrue(restored)
        self.assertTrue(self.answer.exists())

    def test_invalid_without_backup_is_left_alone(self):
        self.answer.write_text("{broken", encoding="utf-8")
        state, restored = session.settle_write_phase(self.answer, None)
        self.assertEqual(state, "invalid")
        self.assertFalse(restored)


if __name__ == "__main__":
    unittest.main()
