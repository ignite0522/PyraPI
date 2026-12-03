"""Offline evaluator tests; point PYRAPI_SCORER at the official scorer if needed."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evaluate_run", ROOT / "scripts" / "evaluate_run.py")
evaluate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evaluate)
DEFAULT_SCORER = ROOT.parent / "\u53c2\u8d5b\u8005\u521d\u59cbDocker" / "scoring" / "score_predictions_v2.py"
SCORER_PATH = Path(os.environ.get("PYRAPI_SCORER", str(DEFAULT_SCORER)))


class OutputSafetyTests(unittest.TestCase):
    def test_output_cannot_live_inside_answer_or_data_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for forbidden in ("answers", "data"):
                with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                    evaluate.validate_output_path(
                        root / forbidden / "nested" / "report.json",
                        root / "data", root / "answers", root / "scorer.py",
                    )

    def test_output_symlink_cannot_escape_safety_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "answers").mkdir()
            (root / "alias").symlink_to(root / "answers", target_is_directory=True)
            with self.assertRaises(ValueError):
                evaluate.validate_output_path(
                    root / "alias" / "report.json",
                    root / "data", root / "answers", root / "scorer.py",
                )

    def test_sources_are_classified_from_index_paths(self):
        examples = {
            "data/host/ecar.json": "ecar",
            "data/host/windows_event_security.xml": "security",
            "data/host/windows_event_sysmon.xml": "sysmon",
            "data/host/bash_history/alice.bash_history": "bash",
            "data/host/syslog.log": "syslog",
            "data/host/web_access.log": "web",
            "data/sensor/ssl.json": "zeek:ssl",
        }
        for filepath, expected in examples.items():
            with self.subTest(filepath=filepath):
                self.assertEqual(evaluate.log_source(filepath), expected)


@unittest.skipUnless(SCORER_PATH.is_file(), "Official scorer unavailable; set PYRAPI_SCORER")
class OfficialScorerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scorer = evaluate.load_scorer(SCORER_PATH)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.data_root = self.root / "data"
        self.answer_root = self.root / "answers"
        self.data_root.mkdir()
        self.answer_root.mkdir()
        self.gold = {
            "ta_physical_ids": {"TA0002": ["pr-a"], "TA0005": ["pr-b"]},
            "physical_id_set": ["pr-a", "pr-b"],
            "storyline_attack_steps": {"S1": ["pr-a"], "S2": ["pr-b"]},
        }
        self.index = {
            "pr-a": {"filepath": "data/host/ecar.json", "linenumber": 1},
            "pr-b": {"filepath": "data/host/windows_event_sysmon.xml", "linenumber": 1},
            "pr-normal": {"filepath": "data/sensor/conn.json", "linenumber": 1},
        }

    def add_scene(self, name, prediction=None, raw=None):
        scene = self.data_root / name
        scene.mkdir()
        (scene / "Label.json").write_text(json.dumps(self.gold), encoding="utf-8")
        (scene / "Label_Index.json").write_text(json.dumps(self.index), encoding="utf-8")
        if prediction is not None or raw is not None:
            answers = self.answer_root / name
            answers.mkdir()
            (answers / "predict.json").write_text(
                raw if raw is not None else json.dumps(prediction), encoding="utf-8",
            )
        return scene

    def correct_prediction(self):
        return {key: self.gold[key] for key in ("ta_physical_ids", "physical_id_set")}

    def test_correct_prediction_matches_official_score(self):
        self.add_scene("correct", prediction=self.correct_prediction())
        report = evaluate.evaluate_run(self.data_root, self.answer_root, self.scorer)
        row = report["scenes"][0]
        self.assertEqual(report["summary"]["mean_score"], 100.0)
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["ta_stage"]["f1"], 1.0)
        self.assertEqual(row["physical_id_set"]["precision"], 1.0)
        self.assertEqual(row["storyline_attack_steps"]["hit_steps"], 2)
        self.assertEqual(row["diagnostics"]["missing_steps"], [])
        self.assertEqual(row["diagnostics"]["sources"]["ecar"]["tp"], 1)
        self.assertEqual(row["diagnostics"]["sources"]["sysmon"]["tp"], 1)

    def test_missing_and_invalid_scenes_count_in_mean(self):
        self.add_scene("correct", prediction=self.correct_prediction())
        self.add_scene("missing")
        self.add_scene("invalid", raw="{broken")
        report = evaluate.evaluate_run(self.data_root, self.answer_root, self.scorer)
        self.assertAlmostEqual(report["summary"]["mean_score"], 100 / 3)
        self.assertEqual(
            report["summary"]["status_counts"],
            {"ok": 1, "missing": 1, "invalid": 1, "error": 0},
        )
        rows = {row["scene"]: row for row in report["scenes"]}
        for name in ("missing", "invalid"):
            self.assertEqual(rows[name]["score"], 0.0)
            self.assertEqual(
                [step["step"] for step in rows[name]["diagnostics"]["missing_steps"]],
                ["S1", "S2"],
            )
            self.assertEqual(rows[name]["diagnostics"]["sources"]["ecar"]["fn"], 1)

    def test_source_false_positives_and_false_negatives(self):
        self.add_scene("partial", prediction={
            "ta_physical_ids": {"TA0002": ["pr-a"]},
            "physical_id_set": ["pr-a", "pr-a", "pr-normal", "pr-unknown"],
        })
        report = evaluate.evaluate_run(self.data_root, self.answer_root, self.scorer)
        row = report["scenes"][0]
        diagnostics = row["diagnostics"]
        self.assertEqual(diagnostics["false_positive_ids"], ["pr-normal", "pr-unknown"])
        self.assertEqual(diagnostics["false_negative_ids"], ["pr-b"])
        self.assertEqual(diagnostics["unknown_prediction_ids"], ["pr-unknown"])
        self.assertEqual(diagnostics["sources"]["ecar"]["submitted"], 1)
        self.assertEqual(diagnostics["sources"]["zeek:conn"]["fp"], 1)
        self.assertEqual(diagnostics["sources"]["unknown"]["fp"], 1)
        self.assertEqual(diagnostics["sources"]["sysmon"]["fn"], 1)
        self.assertEqual(diagnostics["missed_tactics"], ["TA0005"])
        self.assertIn("source errors (FP/FN):", evaluate.format_table(report))
        self.assertIn("zeek:conn=1/0", evaluate.format_table(report))

    def test_invalid_schema_is_not_treated_as_valid_empty_prediction(self):
        self.add_scene("invalid", prediction={"physical_id_set": []})
        row = evaluate.evaluate_run(self.data_root, self.answer_root, self.scorer)["scenes"][0]
        self.assertEqual(row["status"], "invalid")
        self.assertEqual(row["score"], 0.0)

    def test_cli_writes_external_json_and_prints_table(self):
        self.add_scene("correct", prediction=self.correct_prediction())
        output = self.root / "reports" / "baseline.json"
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            exit_code = evaluate.main([
                "--data-root", str(self.data_root), "--answer-root", str(self.answer_root),
                "--scorer", str(SCORER_PATH), "--output", str(output),
            ])
        self.assertEqual(exit_code, 0)
        self.assertIn("Mean: 100.000", stream.getvalue())
        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["scene_count"], 1)
        self.assertEqual(len(report["scorer_sha256"]), 64)
        self.assertEqual(list(self.answer_root.rglob("*.json")), [
            self.answer_root / "correct" / "predict.json",
        ])

    def test_cli_returns_two_for_missing_scene(self):
        self.add_scene("missing")
        output = self.root / "missing-report.json"
        with contextlib.redirect_stdout(io.StringIO()):
            exit_code = evaluate.main([
                "--data-root", str(self.data_root), "--answer-root", str(self.answer_root),
                "--scorer", str(SCORER_PATH), "--output", str(output),
            ])
        self.assertEqual(exit_code, 2)
        self.assertEqual(json.loads(output.read_text())["summary"]["mean_score"], 0.0)

    def test_missing_gold_is_an_error_not_silently_skipped(self):
        scene = self.add_scene("broken-data")
        (scene / "Label.json").unlink()
        report = evaluate.evaluate_run(self.data_root, self.answer_root, self.scorer)
        self.assertEqual(report["summary"]["scene_count"], 1)
        self.assertEqual(report["summary"]["status_counts"]["error"], 1)
        self.assertEqual(report["summary"]["mean_score"], 0.0)


if __name__ == "__main__":
    unittest.main()
