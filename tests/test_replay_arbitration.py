"""Pure, label-free regressions for offline tactical arbitration replay."""

import copy
from pathlib import Path
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import replay_arbitration as replay


def prediction(tactics=None, physical=None):
    return {
        "ta_physical_ids": {} if tactics is None else tactics,
        "physical_id_set": [] if physical is None else physical,
    }


class ArbitrationPolicyTests(unittest.TestCase):
    def test_strategy_inventory_has_stable_reporting_order(self):
        self.assertEqual(list(replay.STRATEGIES), [
            "original", "a_top3_fill", "b_top3_fill", "alternate_top3",
            "rrf_all_k60", "rrf_top3_k60", "rrf_top3_k1",
        ])
        self.assertEqual(replay.TA_LIMIT, 3)

    def test_scoring_window_slices_before_deduplicating(self):
        self.assertEqual(replay.scoring_window(["a", "a", "b", "hidden"]), ["a", "b"])
        self.assertEqual(replay.scoring_window(["a", "a", "a", "hidden"]), ["a"])
        self.assertEqual(replay.scoring_window([]), [])

    def test_unique_and_interleave_preserve_first_occurrence_and_unequal_tails(self):
        self.assertEqual(replay.unique(["b", "a", "b", "c", "a"]), ["b", "a", "c"])
        self.assertEqual(replay.interleave(["a", "b", "c"], ["x"]), ["a", "x", "b", "c"])
        self.assertEqual(replay.interleave(["a"], ["x", "y", "z"]), ["a", "x", "y", "z"])
        self.assertEqual(replay.interleave([], ["x", "y"]), ["x", "y"])

    def test_original_replay_preserves_shared_tail_promotion_as_control(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "shared-tail"]})
        b = prediction({"TA0002": ["b1", "b2", "b3", "shared-tail"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "original")["ta_physical_ids"]["TA0002"],
            ["shared-tail", "a1", "b1", "a2", "b2", "a3", "b3"],
        )

    def test_original_policy_keeps_ten_while_other_policies_keep_three(self):
        a = prediction({"TA0002": [f"a{i}" for i in range(8)]})
        b = prediction({"TA0002": [f"b{i}" for i in range(8)]})
        original = replay.merge_prediction(a, b, "original")["ta_physical_ids"]["TA0002"]
        self.assertEqual(original, [
            "a0", "b0", "a1", "b1", "a2", "b2", "a3", "b3", "a4", "b4",
        ])
        for strategy in replay.STRATEGIES:
            if strategy != "original":
                with self.subTest(strategy=strategy):
                    result = replay.merge_prediction(a, b, strategy)
                    self.assertEqual(len(result["ta_physical_ids"]["TA0002"]), 3)

    def test_a_top_three_stays_intact_without_promoting_common_tail(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "tail"]})
        b = prediction({"TA0002": ["b1", "b2", "b3", "tail"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "a_top3_fill")["ta_physical_ids"],
            {"TA0002": ["a1", "a2", "a3"]},
        )

    def test_a_fill_uses_b_window_but_never_a_hidden_fourth_position(self):
        a = prediction({"TA0002": ["a1", "a1", "a2", "a-hidden"]})
        b = prediction({"TA0002": ["a2", "b1", "b2", "b-hidden"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "a_top3_fill")["ta_physical_ids"]["TA0002"],
            ["a1", "a2", "b1"],
        )

    def test_b_fill_is_symmetric_and_does_not_consume_hidden_fourth_position(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "a-hidden"]})
        b = prediction({"TA0002": ["b1", "b1", "b2", "b-hidden"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "b_top3_fill")["ta_physical_ids"]["TA0002"],
            ["b1", "b2", "a1"],
        )

    def test_alternate_policy_interleaves_original_windows_then_deduplicates(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "tail"]})
        b = prediction({"TA0002": ["a1", "b1", "b2", "tail"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "alternate_top3")["ta_physical_ids"]["TA0002"],
            ["a1", "a2", "b1"],
        )

    def test_rrf_all_can_promote_shared_tail_but_window_policies_cannot(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "tail"]})
        b = prediction({"TA0002": ["b1", "b2", "b3", "tail"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "rrf_all_k60")["ta_physical_ids"]["TA0002"],
            ["tail", "a1", "b1"],
        )
        for strategy in ("rrf_top3_k60", "rrf_top3_k1"):
            with self.subTest(strategy=strategy):
                self.assertEqual(
                    replay.merge_prediction(a, b, strategy)["ta_physical_ids"]["TA0002"],
                    ["a1", "b1", "a2"],
                )

    def test_rrf_k_changes_weight_and_uses_stable_exact_fraction_ties(self):
        a = prediction({"TA0002": ["a", "b", "shared"]})
        b = prediction({"TA0002": ["c", "d", "shared"]})
        self.assertEqual(
            replay.merge_prediction(a, b, "rrf_top3_k60")["ta_physical_ids"]["TA0002"],
            ["shared", "a", "c"],
        )
        # At k=1: 1/(1+1) == 2/(1+3). First occurrence breaks the exact tie.
        self.assertEqual(
            replay.merge_prediction(a, b, "rrf_top3_k1")["ta_physical_ids"]["TA0002"],
            ["a", "shared", "c"],
        )

    def test_rrf_ties_do_not_depend_on_lexical_id_sorting(self):
        for _ in range(3):
            self.assertEqual(
                replay.reciprocal_rank_fusion(["z-first", "m-second"], ["a-first", "b-second"], 60),
                ["z-first", "a-first", "m-second"],
            )

    def test_rrf_repeated_ids_only_receive_one_vote_per_input_list(self):
        self.assertEqual(
            replay.reciprocal_rank_fusion(["a", "a", "c"], ["b", "b", "b"], 60),
            ["a", "b", "c"],
        )

    def test_rrf_window_slices_before_duplicate_removal(self):
        a = prediction({"TA0002": ["a", "a", "b", "tail"]})
        b = prediction({"TA0002": ["c", "c", "d", "tail"]})
        for strategy in ("rrf_top3_k60", "rrf_top3_k1"):
            with self.subTest(strategy=strategy):
                self.assertEqual(
                    replay.merge_prediction(a, b, strategy)["ta_physical_ids"]["TA0002"],
                    ["a", "c", "b"],
                )

    def test_all_policies_preserve_same_ordered_physical_union(self):
        a = prediction({"TA0002": ["tactic-only"]}, ["z", "shared", "z", "a"])
        b = prediction({"TA0002": ["other-tactic-only"]}, ["b", "shared", "c", "b"])
        for strategy in replay.STRATEGIES:
            with self.subTest(strategy=strategy):
                result = replay.merge_prediction(a, b, strategy)
                self.assertEqual(result["physical_id_set"], ["z", "shared", "a", "b", "c"])
                self.assertNotIn("tactic-only", result["physical_id_set"])
                self.assertNotIn("other-tactic-only", result["physical_id_set"])

    def test_tactic_keys_are_sorted_and_one_sided_scalar_values_are_supported(self):
        a = prediction({"TA0009": "a9", "TA0002": ["a2"]})
        b = prediction({"TA0007": ["b7"], "TA0002": []})
        for strategy in replay.STRATEGIES:
            with self.subTest(strategy=strategy):
                tactics = replay.merge_prediction(a, b, strategy)["ta_physical_ids"]
                self.assertEqual(list(tactics), ["TA0002", "TA0007", "TA0009"])
                self.assertEqual(tactics["TA0007"], ["b7"])
                self.assertEqual(tactics["TA0009"], ["a9"])

    def test_empty_tactics_are_omitted_and_empty_inputs_are_valid(self):
        for strategy in replay.STRATEGIES:
            with self.subTest(strategy=strategy):
                result = replay.merge_prediction(prediction({"TA0002": []}), prediction(), strategy)
                self.assertEqual(result, prediction())

    def test_unknown_strategy_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown strategy"):
            replay.merge_prediction(prediction(), prediction(), "not-a-policy")

    def test_merge_and_review_do_not_mutate_inputs_or_share_output_lists(self):
        a = prediction({"TA0002": ["a", "a", "b", "tail"]}, ["a", "x"])
        b = prediction({"TA0002": ["b", "c", "d", "tail"]}, ["b", "y"])
        before = copy.deepcopy((a, b))
        for strategy in replay.STRATEGIES:
            merged = replay.merge_prediction(a, b, strategy)
            rows = replay.review_rows(a, b, merged)
            self.assertEqual((a, b), before)
            rows[0]["A_scoring_window"].append("row-mutation")
            merged["physical_id_set"].append("physical-mutation")
            merged["ta_physical_ids"]["TA0002"].append("tactic-mutation")
            self.assertEqual((a, b), before)

    def test_pure_policy_and_review_do_not_read_files_or_use_scorer(self):
        a = prediction({"TA0002": ["a"]}, ["a"])
        b = prediction({"TA0002": ["b"]}, ["b"])
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("file access")), \
             mock.patch.object(Path, "read_text", side_effect=AssertionError("file access")), \
             mock.patch.object(replay, "load_scorer", side_effect=AssertionError("scorer access")), \
             mock.patch.object(replay, "correct_tactics", side_effect=AssertionError("gold access")):
            for strategy in replay.STRATEGIES:
                with self.subTest(strategy=strategy):
                    merged = replay.merge_prediction(a, b, strategy)
                    rows = replay.review_rows(a, b, merged)
                    self.assertEqual(len(rows), 1)


class ArbitrationReviewTests(unittest.TestCase):
    def test_deferred_candidates_and_shared_hidden_tail_are_explicit(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "tail"]})
        b = prediction({"TA0002": ["b1", "b2", "b3", "tail"]})
        merged = replay.merge_prediction(a, b, "a_top3_fill")
        row = replay.review_rows(a, b, merged)[0]
        self.assertEqual(row["A_deferred_scored_candidates"], [])
        self.assertEqual(row["B_deferred_scored_candidates"], ["b1", "b2", "b3"])
        self.assertEqual(row["shared_only_beyond_both_windows"], ["tail"])
        self.assertEqual(row["selected_outside_both_windows"], [])
        self.assertTrue(row["requires_review"])

    def test_original_tail_promotion_is_reported_with_actual_source_ranks(self):
        a = prediction({"TA0002": ["a1", "a2", "a3", "tail"]})
        b = prediction({"TA0002": ["b1", "b2", "b3", "tail"]})
        merged = replay.merge_prediction(a, b, "original")
        row = replay.review_rows(a, b, merged)[0]
        self.assertEqual(row["selected_scoring_window"], ["tail", "a1", "b1"])
        self.assertEqual(row["selected_outside_both_windows"], ["tail"])
        self.assertEqual(row["A_deferred_scored_candidates"], ["a2", "a3"])
        self.assertEqual(row["B_deferred_scored_candidates"], ["b2", "b3"])
        self.assertEqual(row["selected_source_ranks"], [
            {"id": "tail", "A": 4, "B": 4},
            {"id": "a1", "A": 1, "B": None},
            {"id": "b1", "A": None, "B": 1},
        ])

    def test_duplicate_positions_do_not_promote_hidden_ids_in_review(self):
        a = prediction({"TA0002": ["a", "a", "b", "hidden"]})
        b = prediction({"TA0002": ["a", "c", "c", "hidden"]})
        merged = replay.merge_prediction(a, b, "a_top3_fill")
        row = replay.review_rows(a, b, merged)[0]
        self.assertEqual(row["A_scoring_window"], ["a", "b"])
        self.assertEqual(row["B_scoring_window"], ["a", "c"])
        self.assertEqual(row["shared_only_beyond_both_windows"], ["hidden"])
        self.assertEqual(row["selected_source_ranks"], [
            {"id": "a", "A": 1, "B": 1},
            {"id": "b", "A": 3, "B": None},
            {"id": "c", "A": None, "B": 2},
        ])

    def test_one_sided_tactics_are_marked_and_rows_stay_sorted(self):
        a = prediction({"TA0009": ["a9"]})
        b = prediction({"TA0002": ["b2"]})
        merged = replay.merge_prediction(a, b, "a_top3_fill")
        rows = replay.review_rows(a, b, merged)
        self.assertEqual([row["tactic"] for row in rows], ["TA0002", "TA0009"])
        self.assertEqual([row["one_sided_tactic"] for row in rows], ["B", "A"])
        self.assertTrue(all(row["requires_review"] for row in rows))

    def test_identical_windows_without_hidden_shared_tail_do_not_require_review(self):
        a = prediction({"TA0002": ["a", "b", "c", "a-only-tail"]})
        b = prediction({"TA0002": ["a", "b", "c", "b-only-tail"]})
        row = replay.review_rows(a, b, replay.merge_prediction(a, b, "a_top3_fill"))[0]
        self.assertFalse(row["requires_review"])
        self.assertIsNone(row["one_sided_tactic"])
        self.assertEqual(row["shared_only_beyond_both_windows"], [])

    def test_agreeing_windows_still_flag_shared_hidden_tail(self):
        a = prediction({"TA0002": ["a", "b", "c", "shared-tail"]})
        b = copy.deepcopy(a)
        row = replay.review_rows(a, b, replay.merge_prediction(a, b, "a_top3_fill"))[0]
        self.assertTrue(row["requires_review"])
        self.assertEqual(row["shared_only_beyond_both_windows"], ["shared-tail"])

    def test_tail_in_only_one_window_is_not_a_shared_hidden_tail(self):
        a = prediction({"TA0002": ["a", "b", "c", "x"]})
        b = prediction({"TA0002": ["x"]})
        row = replay.review_rows(a, b, replay.merge_prediction(a, b, "a_top3_fill"))[0]
        self.assertEqual(row["shared_only_beyond_both_windows"], [])
        self.assertEqual(row["B_deferred_scored_candidates"], ["x"])

    def test_review_reports_missing_selected_tactic_as_deferred(self):
        a = prediction({"TA0002": ["a", "b"]})
        b = prediction({"TA0002": ["b", "c"]})
        row = replay.review_rows(a, b, prediction())[0]
        self.assertEqual(row["selected_scoring_window"], [])
        self.assertEqual(row["A_deferred_scored_candidates"], ["a", "b"])
        self.assertEqual(row["B_deferred_scored_candidates"], ["b", "c"])
        self.assertTrue(row["requires_review"])


if __name__ == "__main__":
    unittest.main()
