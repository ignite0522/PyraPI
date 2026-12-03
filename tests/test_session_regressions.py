"""Known v19c regressions, kept as expected failures until individually fixed."""
import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from submission_agent import runner, session


def prediction(*ids):
    return {"physical_id_set": list(ids), "ta_physical_ids": {"TA0002": list(ids)}}


class SessionRegressionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scene = "example"
        self.data = self.root / self.scene / "data"
        self.data.mkdir(parents=True)
        self.index = self.data.parent / "Label_Index.json"
        self.index.write_text(json.dumps({
            "pr-a": {"filepath": "data/HOST/ecar.json", "linenumber": 1},
            "pr-b": {"filepath": "data/HOST/windows_event_sysmon.xml", "linenumber": 1},
        }), encoding="utf-8")
        self.scenarios = [(self.scene, self.index, self.data)]
        self.output = self.root / "answers"
        self.sync = runner.AnswerSync(self.output, self.scenarios)

    def run_scripted_agent(self, role, invalid_tail=False, exit_code=0):
        """Expose a valid draft for one sync tick, then optionally interrupt a write."""
        agent = session.BlackboardAgents(
            "http://unused.invalid", "dummy-test-key", ["deepseek-v4.1-flash"],
            budget_yuan=1e9, deadline=time.time() + 600, on_answer=self.sync)
        agent.prepare(1)
        self.addCleanup(agent.cleanup)
        good = prediction("pr-a")
        scene = self.scene

        class Process:
            pid = -1

            def __init__(self, cwd):
                self.stdout = io.BytesIO()
                self.answer = Path(cwd) / "answers" / f"{scene}.json"
                self.poll_count = 0
                self.returncode = None

            def poll(self):
                self.poll_count += 1
                if self.poll_count == 1:
                    self.answer.write_text(json.dumps(good), encoding="utf-8")
                    os.utime(self.answer, (100, 100))
                if self.poll_count <= 5:
                    return None
                if invalid_tail:
                    self.answer.write_text("{", encoding="utf-8")
                    os.utime(self.answer, (200, 200))
                self.returncode = exit_code
                return self.returncode

            def wait(self):
                return self.returncode

        def launch(*args, **kwargs):
            return Process(kwargs["cwd"])

        with patch.object(session.subprocess, "Popen", side_effect=launch), \
                patch.object(session.time, "sleep"), \
                patch.object(session, "kill_stuck_tools"), \
                contextlib.redirect_stderr(io.StringIO()):
            info = agent.run_scene(self.scene, self.index, self.data, role, 0.4, 5.5)
        return agent, info

    def read_published(self):
        return json.loads((self.output / self.scene / "predict.json").read_text())

    def assert_handoff_keeps_both_drafts(self, role, invalid_tail):
        agent, _ = self.run_scripted_agent(role, invalid_tail=invalid_tail)
        other = "B" if role == "A" else "A"
        agent.drafts[(self.scene, other)] = prediction("pr-b")
        with contextlib.redirect_stderr(io.StringIO()):
            agent._build_fallbacks(self.scenarios)
        self.assertEqual(set(self.read_published()["physical_id_set"]), {"pr-a", "pr-b"})

    def test_completed_valid_drafts_survive_handoff(self):
        for role in ("A", "B"):
            with self.subTest(role=role):
                self.assert_handoff_keeps_both_drafts(role, invalid_tail=False)

    def test_interrupted_a_keeps_already_published_answer_before_handoff(self):
        self.run_scripted_agent("A", invalid_tail=True)
        self.assertEqual(self.read_published(), prediction("pr-a"))

    @unittest.expectedFailure
    def test_shared_tail_candidate_does_not_displace_both_valid_top_threes(self):
        a = prediction("pr-a1", "pr-a2", "pr-a3", "pr-shared-tail")
        b = prediction("pr-b1", "pr-b2", "pr-b3", "pr-shared-tail")
        correct = {"pr-a2", "pr-b2"}
        for answer in (a, b):
            self.assertTrue(correct.intersection(answer["ta_physical_ids"]["TA0002"][:3]))
        merged = session.union_answer(a, b)
        self.assertTrue(correct.intersection(merged["ta_physical_ids"]["TA0002"][:3]))

    @unittest.expectedFailure
    def test_disjoint_multisource_ids_do_not_prove_different_chains(self):
        # These are two physical records of the same synthetic process action.
        index = json.loads(self.index.read_text())
        report = session.compare_report(self.scene, prediction("pr-a"), prediction("pr-b"), index)
        self.assertNotIn("两人追的是**不同的攻击链**", report)

    @unittest.expectedFailure
    def test_latest_valid_a_survives_invalid_tail_and_handoff(self):
        self.assert_handoff_keeps_both_drafts("A", invalid_tail=True)

    @unittest.expectedFailure
    def test_latest_valid_b_survives_invalid_tail_and_handoff(self):
        self.assert_handoff_keeps_both_drafts("B", invalid_tail=True)

    @unittest.expectedFailure
    def test_nonzero_agent_exit_is_not_reported_as_finished(self):
        _, info = self.run_scripted_agent("A", exit_code=9)
        self.assertNotEqual(info["stopped"], "finished")

    @unittest.expectedFailure
    def test_explicit_empty_answer_retracts_previous_prediction(self):
        path = self.root / "draft.json"
        with contextlib.redirect_stderr(io.StringIO()):
            path.write_text(json.dumps(prediction("pr-a")), encoding="utf-8")
            self.sync._sync_one(self.scene, path)
            empty = {"physical_id_set": [], "ta_physical_ids": {}}
            path.write_text(json.dumps(empty), encoding="utf-8")
            self.sync._sync_one(self.scene, path)
        self.assertEqual(self.read_published(), empty)


if __name__ == "__main__":
    unittest.main()
