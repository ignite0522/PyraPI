"""Test baseline launch preparation without a real Docker daemon or API call."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("run_baseline", ROOT / "scripts" / "run_baseline.py")
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)


class BaselinePreparationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.args = argparse.Namespace(
            image="pyrapi:test-immutable", base_url="https://model.invalid/v1",
            model="test-model", workers=3, stop_yuan=2.4, deadline_minutes=52,
        )

    def make_scene(self, name="example scene"):
        scene = self.root / "training" / name
        (scene / "data").mkdir(parents=True)
        (scene / "Label_Index.json").write_text("{}", encoding="utf-8")
        (scene / "Label.json").write_text('{"private": "label-fixture"}', encoding="utf-8")
        return scene

    @staticmethod
    def options(command, option):
        return [command[index + 1] for index, value in enumerate(command[:-1]) if value == option]

    def test_api_key_is_passed_by_environment_name_only(self):
        secret = "synthetic-test-secret-never-an-actual-key"
        scene = self.make_scene()
        with patch.dict(os.environ, {"OPENAI_API_KEY": secret}):
            command = baseline.docker_command(
                self.args, self.root / "run with spaces", [scene], "baseline-test"
            )
        environment = self.options(command, "-e")
        self.assertEqual(environment.count("OPENAI_API_KEY"), 1)
        self.assertFalse(any(value.startswith("OPENAI_API_KEY=") for value in environment))
        self.assertNotIn(secret, json.dumps(command))
        self.assertIn('OPENAI_MODEL=["test-model"]', environment)

    def test_only_index_and_log_data_are_mounted_readonly(self):
        scene = self.make_scene()
        command = baseline.docker_command(
            self.args, self.root / "run", [scene], "baseline-test"
        )
        mounts = self.options(command, "--mount")
        training_mounts = [value for value in mounts if ",target=/data/" in value]
        self.assertEqual(len(training_mounts), 2)
        for name in ("Label_Index.json", "data"):
            self.assertIn(
                f"type=bind,source={scene / name},target=/data/{scene.name}/{name},readonly",
                training_mounts,
            )
        self.assertFalse(any("Label.json" in value for value in mounts))
        self.assertFalse(any(f"source={scene}," in value for value in mounts))
        self.assertFalse(any(f"source={scene.parent}," in value for value in mounts))

    def test_answers_diagnostics_and_bootstrap_are_separate(self):
        scene = self.make_scene()
        run_root = self.root / "run"
        command = baseline.docker_command(self.args, run_root, [scene], "baseline-test")
        mounts = self.options(command, "--mount")
        self.assertIn(f"type=bind,source={run_root / 'answers'},target=/output", mounts)
        self.assertIn(f"type=bind,source={run_root / 'diagnostics'},target=/diagnostics", mounts)
        bootstrap = [value for value in mounts if ",target=/bootstrap/" in value]
        self.assertEqual(len(bootstrap), 1)
        self.assertTrue(bootstrap[0].endswith(",readonly"))
        self.assertEqual(
            command[-4:], ["--entrypoint", "python3", self.args.image, "/bootstrap/trace_baseline.py"]
        )
        self.assertIn("linux/amd64", command)

    def test_discovery_does_not_require_or_return_label_files(self):
        first = self.make_scene("b-scene")
        second = self.make_scene("a-scene")
        (second / "Label.json").unlink()
        incomplete = first.parent / "incomplete"
        incomplete.mkdir()
        (incomplete / "Label_Index.json").write_text("{}", encoding="utf-8")
        self.assertEqual(baseline.discover(first.parent), [second, first])

    def test_source_hashes_are_relative_stable_and_ignore_bytecode(self):
        agent = self.root / "submission_agent"
        (agent / "workspace").mkdir(parents=True)
        (agent / "__pycache__").mkdir()
        contents = {
            "submission_agent/runner.py": b"print('fixture')\n",
            "submission_agent/workspace/TASK.md": b"Fixture task.\n",
        }
        for name, data in contents.items():
            (self.root / name).write_bytes(data)
        (agent / "__pycache__" / "runner.pyc").write_bytes(b"ignored")
        (agent / "runner.pyc").write_bytes(b"ignored bytecode")
        (agent / ".DS_Store").write_bytes(b"ignored metadata")
        (agent / "workspace" / "._TASK.md").write_bytes(b"ignored metadata")
        (self.root / "README.md").write_text("Ignored documentation.", encoding="utf-8")
        expected = {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}
        self.assertEqual(baseline.source_hashes(self.root), expected)
        self.assertEqual(baseline.source_hashes(self.root), baseline.source_hashes(self.root))
        (agent / "__pycache__" / "runner.pyc").write_bytes(b"changed ignored bytes")
        self.assertEqual(baseline.source_hashes(self.root), expected)
        (agent / "runner.py").write_bytes(b"print('changed fixture')\n")
        changed = baseline.source_hashes(self.root)
        self.assertNotEqual(changed["submission_agent/runner.py"], expected["submission_agent/runner.py"])
        self.assertEqual(
            changed["submission_agent/workspace/TASK.md"],
            expected["submission_agent/workspace/TASK.md"],
        )

    def test_image_hashing_disables_network_and_does_not_pass_credentials(self):
        expected = {"submission_agent/runner.py": "fixture-sha256"}
        with patch.object(baseline, "output", return_value=json.dumps(expected)) as output:
            self.assertEqual(baseline.image_source_hashes("pyrapi:fixture"), expected)
        command = output.call_args.args[0]
        self.assertIn("--network", command)
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertNotIn("-e", command)
        self.assertNotIn("--mount", command)
        self.assertIn("pyrapi:fixture", command)
        compile(command[-1], "<image-source-hashes>", "exec")

    def test_nonfinite_and_out_of_range_limits_fail_before_docker(self):
        cases = [
            ("--stop-yuan", "nan"), ("--stop-yuan", "inf"),
            ("--stop-yuan", "0"), ("--stop-yuan", "3.1"),
            ("--deadline-minutes", "nan"), ("--deadline-minutes", "inf"),
            ("--deadline-minutes", "0"), ("--deadline-minutes", "61"),
            ("--workers", "0"),
        ]
        for option, value in cases:
            with (
                self.subTest(option=option, value=value),
                patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-secret"}),
                patch.object(baseline, "output") as output,
                patch.object(baseline.subprocess, "Popen") as popen,
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as error,
            ):
                baseline.main([option, value])
            self.assertEqual(error.exception.code, 2)
            output.assert_not_called()
            popen.assert_not_called()

    def test_source_mismatch_fails_before_paid_container_starts(self):
        scene = self.make_scene()
        with (
            patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-secret"}),
            patch.object(baseline, "load_scorer", return_value=object()),
            patch.object(baseline, "output", return_value=json.dumps([
                {"Architecture": "amd64", "Id": "sha256:fixture"},
            ])),
            patch.object(baseline, "source_hashes", return_value={"runner.py": "host"}),
            patch.object(baseline, "image_source_hashes", return_value={"runner.py": "image"}),
            patch.object(baseline.subprocess, "Popen") as popen,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as error,
        ):
            baseline.main([
                "--data-root", str(scene.parent),
                "--output-root", str(self.root / "runs"),
            ])
        self.assertEqual(error.exception.code, 2)
        popen.assert_not_called()
        self.assertFalse((self.root / "runs").exists())

    def test_unsafe_experiment_labels_fail_before_docker(self):
        for label in ("../other", "", "UPPER", "x" * 49, "bad label"):
            with (
                self.subTest(label=label),
                patch.object(baseline, "output") as output,
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as error,
            ):
                baseline.main(["--label", label])
            self.assertEqual(error.exception.code, 2)
            output.assert_not_called()

    def test_main_redacts_logs_and_keeps_key_out_of_metadata(self):
        scene = self.make_scene("fixture-scene")
        project = self.root / "project"
        (project / "scripts").mkdir(parents=True)
        (project / "submission_agent").mkdir()
        (project / "scripts" / "trace_baseline.py").write_text("# Fixture\n", encoding="utf-8")
        (project / "submission_agent" / "runner.py").write_text("# Fixture\n", encoding="utf-8")
        scorer_path = self.root / "scorer.py"
        scorer_path.write_text("# External scorer fixture\n", encoding="utf-8")
        secret = "synthetic-test-secret-never-an-actual-key"
        process = Mock()
        process.stdout = iter([f"A diagnostic containing {secret}\n", "Finished.\n"])
        process.wait.return_value = 0
        process.poll.return_value = 0
        image = [{"Architecture": "amd64", "Id": "sha256:fixture"}]

        def fake_output(command, cwd=None):
            if command[:3] == ["docker", "image", "inspect"]:
                return json.dumps(image)
            if command[:2] == ["docker", "run"]:
                return json.dumps(baseline.source_hashes(project))
            if command == ["git", "rev-parse", "HEAD"]:
                return "fixture-revision"
            raise AssertionError(f"Unexpected external command: {command}")

        report = {
            "summary": {
                "scene_count": 1, "mean_score": 100.0, "diagnostics_errors": 0,
                "status_counts": {"ok": 1, "missing": 0, "invalid": 0, "error": 0},
                "unmatched_answer_scenes": [],
            },
            "scenes": [{"scene": scene.name, "status": "ok", "score": 100.0}],
        }
        captured = io.StringIO()
        with (
            patch.object(baseline, "PROJECT", project),
            patch.object(baseline, "output", side_effect=fake_output),
            patch.object(baseline, "load_scorer", return_value=object()),
            patch.object(baseline, "evaluate_run", return_value=report),
            patch.object(baseline.subprocess, "Popen", return_value=process) as popen,
            patch.dict(os.environ, {"OPENAI_API_KEY": secret}),
            contextlib.redirect_stdout(captured),
        ):
            code = baseline.main([
                "--data-root", str(scene.parent),
                "--output-root", str(self.root / "runs"),
                "--scorer", str(scorer_path),
                "--label", "v20a-evidence",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(popen.call_count, 1)
        self.assertNotIn(secret, json.dumps(popen.call_args.args[0]))
        self.assertNotIn(secret, captured.getvalue())
        run = next((self.root / "runs").iterdir())
        metadata = json.loads((run / "metadata.json").read_text(encoding="utf-8"))
        self.assertFalse(metadata["labels_mounted"])
        self.assertEqual(metadata["kind"], "image-evaluation")
        self.assertEqual(metadata["label"], "v20a-evidence")
        self.assertTrue(run.name.startswith("v20a-evidence-"))
        self.assertEqual(metadata["image_id"], "sha256:fixture")
        self.assertEqual(metadata["container_exit_code"], 0)
        self.assertEqual(metadata["scenes"], ["fixture-scene"])
        self.assertEqual(metadata["host_source_sha256"], metadata["image_source_sha256"])
        self.assertNotIn(secret, json.dumps(metadata))
        self.assertIn("[REDACTED]", (run / "controller.log").read_text(encoding="utf-8"))
        self.assertTrue((run / "reports" / "baseline.json").is_file())


if __name__ == "__main__":
    unittest.main()
