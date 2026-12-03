"""Tactic handoff invariants without labels or model calls."""
import itertools
import unittest

from submission_agent.session import compare_report, union_answer


def draft(ids=(), **tactics):
    return {"physical_id_set": list(ids), "ta_physical_ids": tactics}


class ArbitrationTests(unittest.TestCase):
    def test_physical_union_is_independent_of_tactic_window(self):
        a = draft(["a", "b"], TA0002=["a", "b", "c"])
        b = draft(["b", "d"], TA0002=["d", "a"])
        result = union_answer(a, b)
        self.assertEqual(result["physical_id_set"], ["a", "b", "d"])
        self.assertEqual(result["ta_physical_ids"], {"TA0002": ["a", "b", "c"]})

    def test_b_only_fills_remaining_slots_with_its_scored_candidates(self):
        a = draft(TA0002=["a", "a", "b", "unscored-a"])
        b = draft(TA0002=["b", "c", "d", "unscored-b"])
        self.assertEqual(union_answer(a, b)["ta_physical_ids"]["TA0002"], ["a", "b", "c"])

    def test_shared_tail_is_not_promoted(self):
        a = draft(TA0005=["a", "b", "c", "shared"])
        b = draft(TA0005=["x", "y", "z", "shared"])
        self.assertEqual(union_answer(a, b)["ta_physical_ids"]["TA0005"], ["a", "b", "c"])

    def test_absent_tactic_uses_other_explorer(self):
        a = draft(TA0002=["a"])
        b = draft(TA0005=["x", "y", "z", "tail"])
        self.assertEqual(union_answer(a, b)["ta_physical_ids"],
                         {"TA0002": ["a"], "TA0005": ["x", "y", "z"]})

    def test_single_draft_and_scalar_candidates(self):
        self.assertEqual(union_answer(None, draft(TA0002="a"))["ta_physical_ids"],
                         {"TA0002": ["a"]})
        self.assertEqual(union_answer(None, None), draft())

    def test_every_a_scored_id_remains_scored_in_original_order(self):
        windows = list(itertools.product(("a", "b", "c"), repeat=3))
        for left, right in itertools.product(windows, windows):
            merged = union_answer(draft(TA0002=list(left)), draft(TA0002=list(right)))
            scored = merged["ta_physical_ids"]["TA0002"]
            prefix = list(dict.fromkeys(left))
            self.assertEqual(scored[:len(prefix)], prefix)
            self.assertLessEqual(len(scored), 3)
            self.assertEqual(len(scored), len(set(scored)))

    def test_report_exposes_b_candidates_displaced_by_capacity(self):
        a = draft(["a"], TA0002=["a", "b", "c"])
        b = draft(["x"], TA0002=["x", "b", "z"])
        index = {i: {"filepath": "data/HOST/ecar.json", "linenumber": 1} for i in ("a", "x")}
        report = compare_report("example", a, b, index)
        self.assertIn("| TA0002 | a, b, c | x, b, z | a, b, c | x, z |", report)
        self.assertNotIn("两人追的是**不同的攻击链**", report)

    def test_report_uses_actual_fallback_after_size_limit(self):
        a = draft(["a"], TA0002=["a"])
        b = draft(["b"], TA0005=["b"])
        index = {i: {"filepath": "data/HOST/ecar.json", "linenumber": 1} for i in ("a", "b")}
        report = compare_report("example", a, b, index, fallback=a)
        self.assertIn("| TA0005 | - | b | - | b |", report)


if __name__ == "__main__":
    unittest.main()
