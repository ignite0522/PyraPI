"""Score synthetic stage artifacts with the official external scorer."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("compare_stages", ROOT / "scripts" / "compare_stages.py")
comparison = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(comparison)
DEFAULT_SCORER = ROOT.parent / "\u53c2\u8d5b\u8005\u521d\u59cbDocker" / "scoring" / "score_predictions_v2.py"
SCORER_PATH = Path(os.environ.get("PYRAPI_SCORER", str(DEFAULT_SCORER)))


@unittest.skipUnless(SCORER_PATH.is_file(), "Official scorer unavailable; set PYRAPI_SCORER")
class CompareStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scorer = comparison.load_scorer(SCORER_PATH)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.run = self.root / "baseline"
        self.trace = self.run / "diagnostics" / "run-fixture"
        self.trace.mkdir(parents=True)
        self.data = self.root / "data"
        self.data.mkdir()
        self.good = {"ta_physical_ids": {"TA0002": ["pr-a"]}, "physical_id_set": ["pr-a"]}
        self.empty = {"ta_physical_ids": {}, "physical_id_set": []}

    def add_scene(self, name="example"):
        scene = self.data / name
        scene.mkdir()
        (scene / "Label.json").write_text(json.dumps({
            **self.good, "storyline_attack_steps": {"S1": ["pr-a"]},
        }), encoding="utf-8")
        (scene / "Label_Index.json").write_text(json.dumps({
            "pr-a": {"filepath": "data/host/ecar.json", "linenumber": 1},
        }), encoding="utf-8")
        return self.trace / "scenes" / comparison._component(name)

    @staticmethod
    def put(path, document=None, raw=None):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw if raw is not None else json.dumps(document), encoding="utf-8")

    def test_latest_valid_publication_wins_over_better_draft(self):
        scene = self.add_scene()
        self.put(scene / "published/A/0001.json", self.good)
        self.put(scene / "published/A/0002.json", self.empty)
        self.put(scene / "published/A/0003.json", raw="{broken")
        self.put(scene / "A/answers/example.json", self.good)
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        result = report["scenes"][0]["stages"]["A"]
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["source_kind"], "published")
        self.assertTrue(result["source"].endswith("0002.json"))
        self.assertEqual(len(result["rejected_published"]), 1)

    def test_version_order_is_numeric(self):
        scene = self.add_scene()
        self.put(scene / "published/J/9999.json", self.empty)
        self.put(scene / "published/J/10000.json", self.good)
        result = comparison.select_prediction(scene, "example", "J", self.scorer)
        self.assertEqual(result["path"].name, "10000.json")

    def test_unpublished_b_answer_and_fallback_priority(self):
        scene = self.add_scene()
        self.put(scene / "published/B/0001.json", self.empty)
        self.put(scene / "B/answers/example.json", self.good)
        self.put(scene / "fallback.json", self.empty)
        self.put(scene / "published/fallback/0001.json", self.good)
        self.put(scene / "published/J/0001.json", self.empty)
        self.put(scene / "J/answers/example.json", self.good)
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        row = report["scenes"][0]
        self.assertEqual(row["stages"]["B"]["score"], 100.0)
        self.assertEqual(row["stages"]["B"]["source_kind"], "workspace_answer")
        self.assertEqual(row["stages"]["fallback"]["score"], 100.0)
        self.assertEqual(row["stages"]["fallback"]["source_kind"], "published")
        self.assertEqual(row["stages"]["J"]["score"], 0.0)
        self.assertEqual(row["deltas"]["J_minus_fallback"]["score"], -100.0)
        self.assertEqual(row["deltas"]["J_minus_fallback"]["weighted_points"], {
            "ta_stage": -30.0, "physical_id_f1": -20.0, "attack_step": -50.0,
        })

    def test_draft_used_when_no_valid_publication_exists(self):
        scene = self.add_scene()
        self.put(scene / "published/A/0001.json", raw="[]")
        self.put(scene / "A/answers/example.json", self.good)
        self.put(scene / "fallback.json", self.good)
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        stages = report["scenes"][0]["stages"]
        self.assertEqual(stages["A"]["source_kind"], "workspace_answer")
        self.assertEqual(stages["A"]["score"], 100.0)
        self.assertEqual(stages["fallback"]["source_kind"], "fallback_file")
        self.assertEqual(stages["fallback"]["score"], 100.0)

    def test_missing_score_is_null_but_macro_is_zero_filled(self):
        scene = self.add_scene("one")
        self.add_scene("two")
        self.put(scene / "A/answers/one.json", self.good)
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        summary = report["summary"]["stages"]["A"]
        self.assertEqual(summary["macro_mean_zero_filled"], 50.0)
        self.assertEqual(summary["mean_valid_score"], 100.0)
        self.assertEqual(summary["coverage"], 0.5)
        self.assertEqual(summary["valid_scenes"], 1)
        missing = report["scenes"][1]["stages"]["A"]
        self.assertEqual(missing["status"], "missing")
        self.assertIsNone(missing["score"])
        self.assertIsNone(report["scenes"][0]["deltas"]["J_minus_A"])
        self.assertEqual(report["summary"]["deltas"]["J_minus_A"]["paired_scenes"], 0)
        self.assertIn("missing", comparison.format_comparison(report))

    def test_invalid_draft_is_reported_as_invalid_not_missing(self):
        scene = self.add_scene()
        self.put(scene / "B/answers/example.json", raw="{broken")
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        result = report["scenes"][0]["stages"]["B"]
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(report["summary"]["stages"]["B"]["coverage"], 0.0)

    def test_sanitized_scene_directory_uses_original_answer_filename(self):
        name = "scene with spaces"
        scene = self.add_scene(name)
        self.put(scene / "A/answers" / f"{name}.json", self.good)
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        self.assertEqual(report["scenes"][0]["stages"]["A"]["score"], 100.0)

    def test_multiple_trace_runs_require_explicit_selection(self):
        self.add_scene()
        another = self.run / "diagnostics" / "run-another"
        another.mkdir()
        with self.assertRaisesRegex(ValueError, "Multiple diagnostic runs"):
            comparison.compare_stages(self.run, self.data, self.scorer)
        report = comparison.compare_stages(self.run, self.data, self.scorer, "run-fixture")
        self.assertEqual(report["trace_root"], str(self.trace.resolve()))
        with self.assertRaises(ValueError):
            comparison.find_trace_root(self.run, "../outside")

    def test_cli_writes_only_reports_and_refuses_answer_output(self):
        scene = self.add_scene()
        for stage in ("A", "B", "J"):
            self.put(scene / stage / "answers/example.json", self.good)
        self.put(scene / "fallback.json", self.good)
        args = [
            "--run-root", str(self.run), "--data-root", str(self.data),
            "--scorer", str(SCORER_PATH),
        ]
        with contextlib.redirect_stdout(io.StringIO()):
            code = comparison.main(args)
        self.assertEqual(code, 0)
        report_path = self.run / "reports/stages.json"
        self.assertTrue(report_path.is_file())
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["stages"]["J"]["macro_mean_zero_filled"], 100.0)
        forbidden = self.run / "answers/stages.json"
        with contextlib.redirect_stderr(io.StringIO()):
            code = comparison.main(args + ["--output", str(forbidden)])
        self.assertEqual(code, 1)
        self.assertFalse(forbidden.exists())

    def test_no_trace_artifacts_remains_explicitly_missing(self):
        self.add_scene()
        self.trace.rmdir()
        report = comparison.compare_stages(self.run, self.data, self.scorer)
        self.assertIsNone(report["trace_root"])
        for stage in comparison.STAGES:
            result = report["scenes"][0]["stages"][stage]
            self.assertEqual(result["status"], "missing")
            self.assertIsNone(result["score"])
            self.assertEqual(report["summary"]["stages"][stage]["macro_mean_zero_filled"], 0.0)


if __name__ == "__main__":
    unittest.main()
