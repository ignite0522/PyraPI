"""Meaningful corruption checks for the independent synthetic-data validator."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("validate_synthetic", ROOT / "scripts" / "validate_synthetic.py")
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)
DEFAULT_SCORER = ROOT.parent / "\u53c2\u8d5b\u8005\u521d\u59cbDocker" / "scoring" / "score_predictions_v2.py"
SCORER = Path(os.environ.get("PYRAPI_SCORER", str(DEFAULT_SCORER)))


class SyntheticValidationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.scene = self.root / "scenes" / "S01"
        self.blind = self.root / "blind" / "S01"
        self.scene.mkdir(parents=True)
        self.index = {}

        def source(path, raw, ids):
            output = self.scene / path
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(raw, encoding="utf-8")
            for number, rid in enumerate(ids, 1):
                self.index[rid] = {"filepath": path, "linenumber": number}

        source("data/WS-01/ecar.json", json.dumps({
            "timestamp_ms": 1704067200000, "hostname": "WS-01", "object": "PROCESS",
            "action": "CREATE", "pid": 300, "objectID": "process-1",
            "properties": {"image_path": "C:\\Windows\\System32\\cmd.exe"},
        }) + "\n", ["pr-process-ecar"])
        source("data/WS-01/windows_event_sysmon.xml", '''<?xml version="1.0"?>
<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>1</EventID><TimeCreated SystemTime="2024-01-01T00:00:00.010Z"/>
<Computer>WS-01</Computer></System><EventData>
<Data Name="ProcessId">300</Data><Data Name="ProcessGuid">{process-1}</Data>
<Data Name="CommandLine">cmd.exe /c echo &amp; exit</Data>
</EventData></Event></Events>
''', ["pr-process-sysmon"])
        source("data/LNX-01/bash_history/user.bash_history",
               "#1704067201\nfind /srv -type f\n#1704067202\nprintf '%s\\n' \\\n+  first second\n", ["pr-bash-normal", "pr-bash-attack"])
        source("data/LNX-01/syslog.log", "<86>1 2024-01-01T00:00:03Z LNX-01 sshd 200 - - Accepted publickey for user\n", ["pr-syslog"])
        source("data/WEB-01/web_access.log", '10.0.0.1 - user [01/Jan/2024:00:00:04 +0000] "GET / HTTP/1.1" 200 10 "-" "curl/8.0"\n', ["pr-web"])
        source("data/SENSOR/conn.json", '{"ts":1704067205.5,"uid":"C1","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2"}\n', ["pr-conn"])
        self.gold = {"ta_physical_ids": {"TA0002": ["pr-process-ecar", "pr-process-sysmon"],
                                         "TA0005": ["pr-bash-attack"]},
                     "physical_id_set": ["pr-process-ecar", "pr-process-sysmon", "pr-bash-attack"],
                     "storyline_attack_steps": {"S1": ["pr-process-ecar", "pr-process-sysmon"],
                                                 "S2": ["pr-bash-attack"]}}
        self.metadata = {"key": "fixture", "background": {}, "events": [
            {"spec": {"kind": "proc", "host": "WS-01", "instance": "p1", "pid": 300,
                      "step": "S1", "ta": ["TA0002"]},
             "physical_ids": ["pr-process-ecar", "pr-process-sysmon"]},
            {"spec": {"kind": "bash", "step": "S2", "ta": ["TA0005"]},
             "physical_ids": ["pr-bash-attack"]},
            {"spec": {"kind": "bash", "step": None, "ta": []},
             "physical_ids": ["pr-bash-normal"]},
        ]}
        self.save()
        self.blind.parent.mkdir()
        shutil.copytree(self.scene, self.blind)
        (self.blind / "Label.json").unlink()

    def save(self):
        (self.scene / "Label_Index.json").write_text(json.dumps(self.index), encoding="utf-8")
        (self.scene / "Label.json").write_text(json.dumps(self.gold), encoding="utf-8")
        (self.root / "metadata").mkdir(exist_ok=True)
        (self.root / "metadata" / "S01.json").write_text(json.dumps(self.metadata), encoding="utf-8")
        (self.root / "manifest.json").write_text(json.dumps({"scenes": [{"scene": "S01"}]}), encoding="utf-8")

    def report(self):
        return validator.validate_dataset(self.root)

    def assert_error(self, fragment):
        report = self.report()
        self.assertFalse(report["ok"])
        self.assertTrue(any(fragment in error for error in report["errors"]), report["errors"])

    def add_access_event(self):
        """An access by the known source to a preexisting target, independently written."""
        path = self.scene / "data/WS-01/ecar.json"
        event = {
            "timestamp_ms": 1704067201000, "hostname": "WS-01", "object": "PROCESS",
            "action": "OPEN", "pid": 300, "objectID": "target-process", "actorID": "process-1",
            "properties": {"target_pid": "724", "target_process_uuid": "target-process"},
        }
        path.write_text(path.read_text(encoding="utf-8") + json.dumps(event) + "\n", encoding="utf-8")
        self.index["pr-access-ecar"] = {"filepath": "data/WS-01/ecar.json", "linenumber": 2}
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        event_xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>10</EventID><TimeCreated SystemTime="2024-01-01T00:00:01.007Z"/>
<Computer>WS-01</Computer></System><EventData>
<Data Name="SourceProcessId">300</Data><Data Name="SourceProcessGUID">{process-1}</Data>
<Data Name="TargetProcessId">724</Data><Data Name="TargetProcessGUID">{target-process}</Data>
</EventData></Event>'''
        path.write_text(path.read_text(encoding="utf-8").replace("</Events>", event_xml + "</Events>"), encoding="utf-8")
        self.index["pr-access-sysmon"] = {"filepath": "data/WS-01/windows_event_sysmon.xml", "linenumber": 2}
        self.metadata["events"].append({
            "spec": {"kind": "access", "host": "WS-01", "pid": 300, "target_pid": 724,
                     "t": 1, "step": None, "ta": []},
            "physical_ids": ["pr-access-ecar", "pr-access-sysmon"],
        })
        self.save()
        for name in ("ecar.json", "windows_event_sysmon.xml"):
            shutil.copyfile(self.scene / "data/WS-01" / name, self.blind / "data/WS-01" / name)
        shutil.copyfile(self.scene / "Label_Index.json", self.blind / "Label_Index.json")

    def test_process_open_uses_actor_as_source_and_object_as_target(self):
        self.add_access_event()
        report = self.report()
        self.assertTrue(report["ok"], report["errors"])
        path = self.scene / "data/WS-01/ecar.json"
        fields = validator._line_record(path, path.read_text(encoding="utf-8").splitlines()[1])
        self.assertEqual(fields["guid"], "process-1")
        self.assertEqual(fields["target_guid"], "target-process")
        self.assertEqual(fields["target_pid"], 724)

    def test_process_open_target_must_agree_across_sources_without_target_creation(self):
        self.add_access_event()
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        path.write_text(path.read_text(encoding="utf-8").replace("{target-process}", "{wrong-target}"), encoding="utf-8")
        self.assert_error("cross-source access target GUIDs disagree")

    def test_process_open_actor_must_agree_with_source_creation(self):
        self.add_access_event()
        path = self.scene / "data/WS-01/ecar.json"
        path.write_text(path.read_text(encoding="utf-8").replace('"actorID": "process-1"', '"actorID": "wrong-source"'), encoding="utf-8")
        self.assert_error("process GUID differs from its creation instance")
        self.assert_error("cross-source access source GUIDs disagree")

    def test_process_open_target_uuid_must_match_its_object_identity(self):
        self.add_access_event()
        path = self.scene / "data/WS-01/ecar.json"
        path.write_text(path.read_text(encoding="utf-8").replace('"target_process_uuid": "target-process"', '"target_process_uuid": "wrong-target"'), encoding="utf-8")
        self.assert_error("PROCESS/OPEN target UUID differs from objectID")

    def test_process_open_target_pid_must_agree_with_spec(self):
        self.add_access_event()
        self.metadata["events"][-1]["spec"]["target_pid"] = 725
        self.save()
        self.assert_error("target PID disagrees with spec")

    def test_all_formats_use_correct_physical_record_numbering(self):
        report = self.report()
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["scenes"][0]["records"], 7)
        self.assertEqual(report["scenes"][0]["sources"]["user.bash_history"], 2)
        self.assertEqual(report["scenes"][0]["blind_hashes_verified"], 6)

    def test_empty_gold_with_only_normal_events_is_valid(self):
        self.gold = {"ta_physical_ids": {}, "physical_id_set": [], "storyline_attack_steps": {}}
        for event in self.metadata["events"]:
            event["spec"]["step"] = None
            event["spec"]["ta"] = []
        self.save()
        report = self.report()
        self.assertTrue(report["ok"], report["errors"])
        if SCORER.is_file():
            report = validator.validate_dataset(self.root, SCORER)
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(report["scenes"][0]["scoring"]["empty"], 100)

    def test_duplicate_location_is_not_silently_deduplicated(self):
        self.index["pr-duplicate"] = dict(self.index["pr-web"])
        self.save()
        self.assert_error("duplicate location")

    def test_missing_index_record_is_rejected(self):
        del self.index["pr-conn"]
        self.save()
        self.assert_error("unindexed record")

    def test_xml_ordinal_is_event_number_not_text_line(self):
        self.index["pr-process-sysmon"]["linenumber"] = 8
        self.save()
        self.assert_error("not one-to-one")

    def test_bash_multiline_command_remains_one_record(self):
        self.index["pr-bash-attack"]["linenumber"] = 5
        self.save()
        self.assert_error("not one-to-one")

    def test_malformed_timestamp_is_rejected(self):
        path = self.scene / "data/SENSOR/conn.json"
        path.write_text('{"ts":"not-a-time"}\n', encoding="utf-8")
        self.assert_error("unparseable record")

    def test_metadata_normal_cannot_be_labeled_malicious(self):
        self.gold["physical_id_set"].append("pr-bash-normal")
        self.gold["storyline_attack_steps"]["S2"].append("pr-bash-normal")
        self.save()
        self.assert_error("normal evidence leaks into gold")

    def test_positive_event_must_have_all_cross_source_tactic_evidence(self):
        self.gold["ta_physical_ids"]["TA0002"].remove("pr-process-sysmon")
        self.save()
        self.assert_error("attack evidence omitted from TA0002")

    def test_step_numbers_must_be_contiguous(self):
        self.gold["storyline_attack_steps"]["S3"] = self.gold["storyline_attack_steps"].pop("S2")
        self.save()
        self.assert_error("ordered and contiguous")

    def test_blind_cannot_contain_labels_or_notes(self):
        (self.blind / "Label.json").write_text(json.dumps(self.gold), encoding="utf-8")
        self.assert_error("must contain only")

    def test_blind_nested_metadata_is_rejected(self):
        (self.blind / "data" / "metadata.json").write_text("{}", encoding="utf-8")
        self.assert_error("non-log or label material")

    def test_blind_data_change_is_detected_even_if_still_valid(self):
        path = self.blind / "data/SENSOR/conn.json"
        path.write_text('{"ts":1704067206.5,"uid":"C2"}\n', encoding="utf-8")
        self.assert_error("blind data differs byte-for-byte")

    def test_pid_identity_disagreement_is_rejected(self):
        self.metadata["events"][0]["spec"]["pid"] = 301
        self.save()
        self.assert_error("process PID disagrees")

    def test_cross_source_process_guid_must_identify_the_same_instance(self):
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        path.write_text(path.read_text(encoding="utf-8").replace("{process-1}", "{another-process}"), encoding="utf-8")
        self.assert_error("cross-source process GUIDs disagree")

    def test_cross_source_event_timestamps_must_agree(self):
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        path.write_text(path.read_text(encoding="utf-8").replace("00:00:00.010Z", "00:00:03.010Z"), encoding="utf-8")
        self.assert_error("cross-source timestamps disagree")

    def test_cross_source_parent_pid_must_agree_with_spec(self):
        self.metadata["events"][0]["spec"]["ppid"] = 200
        self.save()
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        path.write_text(path.read_text(encoding="utf-8").replace("</EventData>", '<Data Name="ParentProcessId">201</Data></EventData>'), encoding="utf-8")
        self.assert_error("parent PID differs")

    def test_cross_source_user_must_agree_with_process_identity(self):
        self.metadata["events"][0]["spec"]["user"] = "alice"
        self.save()
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        path.write_text(path.read_text(encoding="utf-8").replace("</EventData>", '<Data Name="User">NT AUTHORITY\\SYSTEM</Data></EventData>'), encoding="utf-8")
        self.assert_error("user disagrees")

    def test_cross_source_logon_must_agree_with_explicit_session(self):
        self.metadata["events"][0]["spec"]["logon_id"] = "0xabc"
        self.save()
        path = self.scene / "data/WS-01/windows_event_sysmon.xml"
        path.write_text(path.read_text(encoding="utf-8").replace("</EventData>", '<Data Name="LogonId">0x3e7</Data></EventData>'), encoding="utf-8")
        self.assert_error("logon session differs")

    def test_zeek_protocol_uid_must_reference_its_connection(self):
        path = self.scene / "data/SENSOR/ssl.json"
        path.write_text(json.dumps({"ts": 1704067205.51, "uid": "different-connection",
                                    "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}) + "\n", encoding="utf-8")
        self.index["pr-ssl"] = {"filepath": "data/SENSOR/ssl.json", "linenumber": 1}
        self.metadata["events"].append({"spec": {"kind": "network", "step": None, "ta": []},
                                        "physical_ids": ["pr-conn", "pr-ssl"]})
        self.save()
        self.assert_error("Zeek protocol UID has no matching connection")

    def test_index_path_cannot_leave_data_root(self):
        self.index["pr-conn"]["filepath"] = "data/../../Label.json"
        self.save()
        self.assert_error("unsafe filepath")

    def test_cli_report_cannot_be_written_inside_blind_data(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            validator.main(["--root", str(self.root), "--output", str(self.blind / "report.json")])

    @unittest.skipUnless(SCORER.is_file(), "Official scorer unavailable; set PYRAPI_SCORER")
    def test_official_scores_detect_real_precision_and_step_damage(self):
        report = validator.validate_dataset(self.root, SCORER)
        self.assertTrue(report["ok"], report["errors"])
        scores = report["scenes"][0]["scoring"]
        self.assertEqual(scores["gold_projection"], 100)
        self.assertEqual(scores["empty"], 0)
        self.assertLess(scores["add_normal"], 100)
        self.assertLess(scores["drop_step"], 100)


if __name__ == "__main__":
    unittest.main()
