"""Offline replay must leave saved answers intact and keep labels off the tool workspace."""
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from replay_completion import replay_scene


class ReplayCompletionTests(unittest.TestCase):
    def test_cli_replay_uses_only_inputs_and_reports_projection_separately(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scene = root / "fixture"
            data = scene / "data/host"
            data.mkdir(parents=True)
            rows = [
                {"object": "PROCESS", "action": action, "objectID": "instance",
                 "timestamp_ms": timestamp, "pid": 100,
                 "properties": {"image_path": "/bin/fixture"}}
                for action, timestamp in (("CREATE", 1700000000000), ("TERMINATE", 1700010000000))
            ]
            (data / "ecar.json").write_text("\n".join(json.dumps(row) for row in rows))
            index = {
                rid: {"filepath": "data/host/ecar.json", "linenumber": number}
                for number, rid in enumerate(("start", "end"), 1)
            }
            (scene / "Label_Index.json").write_text(json.dumps(index))
            (scene / "Label.json").write_text('{"ids": ["start", "end"]}')
            answer = root / "answer.json"
            answer.write_text('{"physical_id_set": ["start"], "ta_physical_ids": {}}\n')
            before = answer.read_bytes()
            scorer = types.SimpleNamespace(
                parse_gold_labels=lambda value: types.SimpleNamespace(physical_ids=set(value["ids"])),
                evaluate_files=lambda gold, prediction: {
                    "score": 50 * len(json.loads(prediction.read_text())["physical_id_set"])
                },
            )
            import replay_completion
            original_run = replay_completion.subprocess.run

            def inspect_workspace(*args, **kwargs):
                workspace = Path(kwargs["cwd"])
                self.assertFalse(list(workspace.rglob("Label.json")))
                self.assertTrue((workspace / "scenes/fixture/Label_Index.json").is_symlink())
                self.assertTrue((workspace / "scenes/fixture/data").is_symlink())
                return original_run(*args, **kwargs)

            with patch.object(replay_completion.subprocess, "run", side_effect=inspect_workspace):
                result = replay_scene(scene, answer, ROOT / "submission_agent/workspace/complete.py", scorer)
            self.assertEqual(answer.read_bytes(), before)
            self.assertEqual(result["candidate_tp"], ["end"])
            self.assertEqual(result["candidate_fp"], [])
            self.assertEqual(result["original_score"], 50)
            self.assertEqual(result["projected_accept_all_score"], 100)
            self.assertTrue(result["input_unchanged"])
            self.assertNotIn("raw", result["candidates"][0])


if __name__ == "__main__":
    unittest.main()
