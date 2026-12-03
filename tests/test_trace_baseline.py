import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from scripts.trace_baseline import BaselineTrace, MAX_FILE_BYTES, _component


class TraceBaselineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.workspace_root = self.root / "workspace"
        self.workspace_root.mkdir()
        self.trace_root = self.root / "trace"
        self.output = self.root / "output"
        self.calls = []
        self.prediction = {
            "physical_id_set": ["pr-one"],
            "ta_physical_ids": {"TA0002": ["pr-one"]},
        }

        def write(path, prediction):
            self.calls.append(("write", prediction))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(prediction), encoding="utf-8")
            return "written"

        self.runner = types.SimpleNamespace(_write=write)
        case = self

        class Agents:
            def __init__(self):
                self.root = case.workspace_root
                self.shared = self.root / "shared"
                self.shared.mkdir(exist_ok=True)
                self.results = {}
                self.drafts = {}
                self.fallback = {}
                self.reports = {}
                self.cost, self.messages = 0.5, 2
                self.tokens_in, self.tokens_cache, self.tokens_out = 100, 20, 10

            def run_scene(self, name, index_path, data_dir, role, money, minutes):
                case.calls.append(("round", name, role, money, minutes))
                info = {"seconds": 2, "answer_ids": 1, "stopped": "finished"}
                self.results[f"{name}/{role}"] = info
                self.drafts[(name, role)] = case.prediction
                if role in ("A", "J"):
                    case.runner._write(case.output / name / "predict.json", case.prediction)
                shutil.rmtree(self.root / f"ws-{name}-{role}" / "work/hits", ignore_errors=True)
                return info

            def _build_fallbacks(self, scenarios):
                case.calls.append(("fallback", scenarios))
                for name, _, _ in scenarios:
                    self.fallback[name] = case.prediction
                    self.reports[name] = "comparison"
                    case.runner._write(case.output / name / "predict.json", case.prediction)
                return "built"

            def cleanup(self):
                case.calls.append(("cleanup",))
                shutil.rmtree(self.root)
                return "cleaned"

        self.agents_class = Agents
        self.agent = Agents()

    def fixture_file(self, relative, text):
        path = self.workspace_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def read_json(self, relative):
        return json.loads((self.trace_root / relative).read_text(encoding="utf-8"))

    def test_round_allowlist_and_cleanup_without_sensitive_files(self):
        self.fixture_file("ws-example-A/TASK.md", "unchanged task")
        self.fixture_file("ws-example-A/notes.md", "notes")
        self.fixture_file("ws-example-A/answers/example.json", json.dumps(self.prediction))
        self.fixture_file("ws-example-A/work/rules/process.py", "def match(*args): return None\n")
        self.fixture_file("ws-example-A/work/coverage.md", "coverage")
        self.fixture_file("ws-example-A/work/make_answer.py", "print('answer builder')\n")
        self.fixture_file("ws-example-A/work/completion.report.json", '{"candidates": 2}')
        self.fixture_file("ws-example-A/work/answer.manifest.json", '{"expect_total": 1}')
        self.fixture_file("ws-example-A/work/answer.report.json", '{"added_ids": ["pr-one"]}')
        self.fixture_file("ws-example-A/.agent/models.json", "SENSITIVE_CONFIG_SENTINEL")
        self.fixture_file("ws-example-A/work/hits/large.jsonl", "RAW_LOG_SENTINEL")
        self.fixture_file("ws-example-A/environment.txt", "ENV_SENTINEL")
        self.fixture_file("ws-example-A/stderr.txt", "STDERR_SENTINEL")
        self.fixture_file("shared/BLACKBOARD.md", "global notes")
        self.fixture_file("shared/tools/reuse.py", "pass\n")
        originals = (self.runner._write, self.agents_class.run_scene,
                     self.agents_class._build_fallbacks, self.agents_class.cleanup)
        with BaselineTrace(self.trace_root, self.runner, self.agents_class):
            result = self.agent.run_scene("example", None, None, "A", 0.4, 5.5)
            self.assertEqual(result, self.agent.results["example/A"])
            self.assertEqual(self.agent.cleanup(), "cleaned")
        self.assertFalse(self.workspace_root.exists())
        self.assertEqual(originals, (self.runner._write, self.agents_class.run_scene,
                                    self.agents_class._build_fallbacks, self.agents_class.cleanup))
        self.assertEqual(self.read_json("scenes/example/A/info.json"), result)
        self.assertEqual(self.read_json("scenes/example/A/controller_draft.json"), self.prediction)
        manifest = self.read_json("scenes/example/A/manifest.json")
        self.assertEqual([rule["path"] for rule in manifest["rule_files"]],
                         ["work/rules/process.py"])
        self.assertEqual([entry["path"] for entry in manifest["helper_files"]],
                         ["work/make_answer.py"])
        self.assertEqual(
            self.read_json("scenes/example/A/work/completion.report.json"), {"candidates": 2})
        self.assertEqual(
            self.read_json("scenes/example/A/work/answer.manifest.json"), {"expect_total": 1})
        self.assertEqual(
            self.read_json("scenes/example/A/work/answer.report.json"), {"added_ids": ["pr-one"]})
        self.assertEqual((self.trace_root / "shared/BLACKBOARD.md").read_text(), "global notes")
        content = "\n".join(p.read_text() for p in self.trace_root.rglob("*") if p.is_file())
        for sentinel in ("SENSITIVE_CONFIG_SENTINEL", "RAW_LOG_SENTINEL",
                         "ENV_SENTINEL", "STDERR_SENTINEL"):
            self.assertNotIn(sentinel, content)
        self.assertEqual(self.read_json("trace_summary.json")["capture_errors"], {})

    def test_publication_versions_and_fallback_keep_original_results(self):
        with BaselineTrace(self.trace_root, self.runner, self.agents_class):
            self.assertEqual(self.runner._write(self.output / "example/predict.json", {}),
                             "written")
            for role in ("A", "B", "J"):
                self.agent.run_scene("example", None, None, role, 0.4, 5.5)
            self.assertEqual(self.agent._build_fallbacks([("example", None, None)]), "built")
        for role in ("A", "J", "fallback"):
            self.assertEqual(self.read_json(f"scenes/example/published/{role}/0001.json"),
                             self.prediction)
        self.assertEqual(self.read_json("scenes/example/published/initial/0001.json"), {})
        self.assertFalse((self.trace_root / "scenes/example/published/B").exists())
        self.assertEqual(self.read_json("scenes/example/B/controller_draft.json"), self.prediction)
        self.assertEqual(self.read_json("scenes/example/fallback.json"), self.prediction)
        self.assertEqual((self.trace_root / "scenes/example/compare.md").read_text(), "comparison")
        self.assertEqual(json.loads((self.output / "example/predict.json").read_text()),
                         self.prediction)

    def test_symlinks_and_oversize_files_are_not_copied(self):
        secret = self.fixture_file("ws-example-A/.agent/secret.py", "PRIVATE_SENTINEL")
        rule = self.workspace_root / "ws-example-A/work/rules/link.py"
        rule.parent.mkdir(parents=True)
        rule.symlink_to(secret)
        self.fixture_file("ws-example-A/work/rules/oversize.py", "x" * (MAX_FILE_BYTES + 1))
        (rule.parent / "linked_dir").symlink_to(secret.parent, target_is_directory=True)
        with BaselineTrace(self.trace_root, self.runner, self.agents_class):
            self.agent.run_scene("example", None, None, "A", 0.4, 5.5)
        rules = self.read_json("scenes/example/A/manifest.json")["rule_files"]
        self.assertEqual({entry["path"]: entry["omitted"] for entry in rules},
                         {"work/rules/link.py": "symlink",
                          "work/rules/oversize.py": "size_limit"})
        self.assertFalse((self.trace_root / "scenes/example/A/work/rules").exists())

    def test_helper_capture_is_shallow_and_reuses_copy_safeguards(self):
        secret = self.fixture_file("ws-example-A/.agent/secret.py", "PRIVATE_SENTINEL")
        self.fixture_file("ws-example-A/work/nested/hidden.py", "NESTED_SENTINEL")
        self.fixture_file("ws-example-A/work/.hidden.py", "HIDDEN_SENTINEL")
        self.fixture_file("ws-example-A/work/oversize.py", "x" * (MAX_FILE_BYTES + 1))
        (self.workspace_root / "ws-example-A/work/link.py").symlink_to(secret)
        with BaselineTrace(self.trace_root, self.runner, self.agents_class):
            self.agent.run_scene("example", None, None, "A", 0.4, 5.5)
        entries = self.read_json("scenes/example/A/manifest.json")["helper_files"]
        self.assertEqual({entry["path"]: entry["omitted"] for entry in entries},
                         {"work/link.py": "symlink", "work/oversize.py": "size_limit"})
        self.assertFalse((self.trace_root / "scenes/example/A/work").exists())

    def test_known_credential_is_redacted_from_captured_helpers_and_notes(self):
        secret = "synthetic-private-key"
        self.fixture_file("ws-example-A/notes.md", f"unintended value {secret}")
        self.fixture_file("ws-example-A/work/build_answer.py", f"# unintended value {secret}\n")
        with patch.dict(os.environ, {"OPENAI_API_KEY": secret}):
            with BaselineTrace(self.trace_root, self.runner, self.agents_class):
                self.agent.run_scene("example", None, None, "A", 0.4, 5.5)
        copied = self.trace_root / "scenes/example/A"
        for relative in ("notes.md", "work/build_answer.py"):
            text = (copied / relative).read_text()
            self.assertNotIn(secret, text)
            self.assertIn("[REDACTED]", text)
        manifest = self.read_json("scenes/example/A/manifest.json")
        self.assertTrue(manifest["helper_files"][0]["redacted"])

    def test_trace_failure_does_not_change_agent_return_or_publication(self):
        with BaselineTrace(self.trace_root, self.runner, self.agents_class) as trace:
            with patch.object(trace, "publication", side_effect=OSError("PRIVATE_SENTINEL")):
                result = self.agent.run_scene("example", None, None, "A", 0.4, 5.5)
        self.assertEqual(result["stopped"], "finished")
        self.assertEqual(json.loads((self.output / "example/predict.json").read_text()),
                         self.prediction)
        self.assertEqual(self.read_json("trace_summary.json")["capture_errors"],
                         {"publication": 1})
        self.assertNotIn("PRIVATE_SENTINEL", (self.trace_root / "trace_summary.json").read_text())

    def test_original_exception_is_preserved_without_message_capture(self):
        def failing(*args, **kwargs):
            raise RuntimeError("PRIVATE_SENTINEL")

        self.agents_class.run_scene = failing
        with BaselineTrace(self.trace_root, self.runner, self.agents_class):
            with self.assertRaisesRegex(RuntimeError, "PRIVATE_SENTINEL"):
                self.agent.run_scene("example", None, None, "A", 0.4, 5.5)
        manifest = self.read_json("scenes/example/A/manifest.json")
        self.assertEqual(manifest["exception_type"], "RuntimeError")
        self.assertNotIn("PRIVATE_SENTINEL",
                         (self.trace_root / "scenes/example/A/manifest.json").read_text())

    def test_thread_local_publications_do_not_mix_scenes(self):
        with BaselineTrace(self.trace_root, self.runner, self.agents_class):
            with ThreadPoolExecutor(max_workers=3) as pool:
                list(pool.map(lambda name: self.agent.run_scene(name, None, None, "A", 0.4, 5.5),
                              ("one", "two", "three")))
        for name in ("one", "two", "three"):
            self.assertEqual(self.read_json(f"scenes/{name}/published/A/0001.json"),
                             self.prediction)

    def test_unsafe_components_stay_inside_trace_root(self):
        for value in ("../other", "/tmp/example", "..", "", "name with spaces"):
            component = _component(value)
            self.assertNotIn("/", component)
            self.assertNotIn(component, ("", ".", ".."))
            self.assertTrue((self.trace_root / component).resolve().is_relative_to(
                self.trace_root.resolve()))

    def test_bootstrap_matches_original_runner_without_model_calls(self):
        project = Path(__file__).resolve().parent.parent
        data = self.root / "data"
        (data / "example/data").mkdir(parents=True)
        (data / "example/Label_Index.json").write_text("{}", encoding="utf-8")
        original_output = self.root / "original-output"
        environment = {
            "USE_PI": "0", "DATA_PATH": str(data),
            "ANSWER_PATH": str(original_output),
            "PYTHONPATH": str(project), "PYTHONDONTWRITEBYTECODE": "1",
        }
        subprocess.run([sys.executable, "-B", "-m", "submission_agent.runner"],
                       cwd=project, env=environment, capture_output=True, check=True)
        environment.update(ANSWER_PATH=str(self.output),
                           PYRAPI_TRACE_ROOT=str(self.trace_root))
        subprocess.run([sys.executable, "-B", str(project / "scripts/trace_baseline.py")],
                       cwd=project, env=environment, capture_output=True, check=True)
        for relative in ("example/predict.json", "done.txt"):
            self.assertEqual((self.output / relative).read_bytes(),
                             (original_output / relative).read_bytes())
        runs = list(self.trace_root.glob("run-*"))
        self.assertEqual(len(runs), 1)
        self.assertEqual(json.loads((runs[0] / "runner_exit.json").read_text()),
                         {"exit_code": 0})
        self.assertEqual(json.loads((runs[0] / "trace_summary.json").read_text())[
            "capture_errors"], {})

    def test_bootstrap_refuses_trace_directory_inside_answers(self):
        project = Path(__file__).resolve().parent.parent
        environment = {
            "USE_PI": "0", "ANSWER_PATH": str(self.output),
            "PYRAPI_TRACE_ROOT": str(self.output / "trace"),
            "PYTHONPATH": str(project), "PYTHONDONTWRITEBYTECODE": "1",
        }
        completed = subprocess.run(
            [sys.executable, "-B", str(project / "scripts/trace_baseline.py")],
            cwd=project, env=environment, capture_output=True, text=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("must not overlap", completed.stderr)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
