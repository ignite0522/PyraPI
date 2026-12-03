"""Synthetic final-stage completion checks without training labels or models."""

import contextlib
from datetime import datetime, timezone
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from xml.sax.saxutils import escape


WORKSPACE = Path(__file__).resolve().parents[1] / "submission_agent" / "workspace"
BASE = 1_700_000_000
WINDOWS_IMAGE = r"C:\Tools\stage.exe"


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, WORKSPACE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


logkit = load_module("completion_test_logkit", "logkit.py")
with mock.patch.dict(sys.modules, {"logkit": logkit}):
    complete = load_module("completion_test_subject", "complete.py")


def ecar(action, *, pid=100, image="/bin/task", ts=BASE, identity="instance-a", kind="PROCESS", **properties):
    data = {
        "object": kind, "action": action, "objectID": identity,
        "properties": {"pid": pid, "image_path": image, **properties},
    }
    if ts is not None:
        data["timestamp_ms"] = ts * 1000
    return json.dumps(data)


def xml(event, *, ts=BASE, **values):
    stamp = ""
    if ts is not None:
        stamp = '<TimeCreated SystemTime="{}"/>'.format(
            datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")
        )
    data = "".join(f'<Data Name="{key}">{escape(str(value))}</Data>' for key, value in values.items())
    return (
        f"<Event><System><EventID>{event}</EventID>{stamp}"
        "<Computer>host.example.test</Computer></System>"
        f"<EventData>{data}</EventData></Event>"
    )


def sysmon(event, *, ts=BASE, pid=100, image=WINDOWS_IMAGE, guid="guid-a"):
    return xml(event, ts=ts, ProcessId=pid, Image=image, ProcessGuid=guid)


def security(event, *, ts=BASE, pid=100, image=WINDOWS_IMAGE):
    fields = (
        {"NewProcessId": hex(pid), "NewProcessName": image, "ProcessId": "0x4"}
        if event == 4688 else {"ProcessId": hex(pid), "ProcessName": image}
    )
    return xml(event, ts=ts, **fields)


def ecar_login(*, ts=BASE, user="DOMAIN\\analyst", session="0x12345", kind=3, outcome="SUCCESS"):
    return ecar(
        "LOGIN", kind="USER_SESSION", ts=ts, principal=user,
        logon_id=session, logon_type=kind, outcome=outcome,
    )


def security_login(*, ts=BASE, user="analyst", domain="DOMAIN", session="0x12345", kind=3):
    return xml(
        4624, ts=ts, TargetUserName=user, TargetDomainName=domain,
        TargetLogonId=session, LogonType=kind,
    )


class CompletionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pyrapi-completion-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scene = "synthetic-scene"
        self.scene_root = self.root / "scenes" / self.scene
        self.scene_root.mkdir(parents=True)
        self.index, self.files = {}, {}
        (self.scene_root / "Label_Index.json").write_text("{}", encoding="utf-8")
        for attribute, value in (("WS", self.root), ("SCENES_DIR", self.root / "scenes")):
            patcher = mock.patch.object(logkit, attribute, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        logkit.drop_cache()
        self.addCleanup(logkit.drop_cache)

    def add(self, filename, records, host="HOST.example.test"):
        filepath = f"data/{host}/{filename}"
        path = self.scene_root / filepath
        path.parent.mkdir(parents=True, exist_ok=True)
        current = self.files.setdefault(filepath, [])
        ids = []
        for raw in records:
            current.append(raw)
            rid = f"pr-synthetic-{len(self.index) + 1:05d}"
            self.index[rid] = {"filepath": filepath, "linenumber": len(current)}
            ids.append(rid)
        path.write_text("\n".join(current) + "\n", encoding="utf-8")
        (self.scene_root / "Label_Index.json").write_text(json.dumps(self.index), encoding="utf-8")
        logkit.drop_cache()
        return ids

    def candidates(self, ids, limit=200):
        return complete.collect_candidates(self.scene, ids, limit)

    def candidate_ids(self, ids):
        return {node["id"] for node in self.candidates(ids)[0]}

    def answer(self, ids, **extra):
        path = self.root / "answer.json"
        path.write_text(json.dumps({"physical_id_set": ids, **extra}, indent=2) + "\n", encoding="utf-8")
        return path

    def invoke(self, path, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return complete.main([self.scene, str(path), *args])

    def test_late_strong_identity_endpoint_without_ordinary_events(self):
        ids = self.add("ecar.json", [
            ecar("CREATE"),
            ecar("TERMINATE", ts=BASE + 12 * 3600),
            ecar("LOAD", kind="MODULE", ts=BASE + 100),
            ecar("READ", kind="FILE", ts=BASE + 101),
            ecar("CONNECT", kind="NETWORK", ts=BASE + 102),
        ])
        candidates, report = self.candidates([ids[0]])
        self.assertEqual([node["id"] for node in candidates], [ids[1]])
        self.assertEqual(candidates[0]["reason"], "process_identity")
        self.assertEqual(candidates[0]["anchor_id"], ids[0])
        self.assertEqual(report["candidate_total"], 1)

    def test_cross_source_bridge_can_recover_other_sources_reverse_endpoints(self):
        ec = self.add("ecar.json", [
            ecar("CREATE", image="c:/TOOLS/stage.exe"),
            ecar("TERMINATE", image="c:/TOOLS/stage.exe", ts=BASE + 43200),
        ])
        sy = self.add("windows_event_sysmon.xml", [
            sysmon(1, ts=BASE + 5),
            sysmon(5, ts=BASE + 43201),
        ])
        se = self.add("windows_event_security.xml", [
            security(4688, ts=BASE + 5),
            security(4689, ts=BASE + 43201),
        ])
        candidates, _ = self.candidates([ec[0]])
        self.assertEqual({node["id"] for node in candidates}, {ec[1], *sy, *se})
        self.assertTrue(all(node["anchor_id"] == ec[0] for node in candidates))
        self.assertEqual(self.candidate_ids([sy[1]]), {ec[0], ec[1], sy[0], *se})

    def test_pid_reuse_with_same_image_and_distinct_stable_ids_stays_separate(self):
        ids = self.add("windows_event_sysmon.xml", [
            sysmon(1), sysmon(5, ts=BASE + 10),
            sysmon(1, ts=BASE + 20, guid="guid-b"),
            sysmon(5, ts=BASE + 30, guid="guid-b"),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), {ids[1]})
        self.assertEqual(self.candidate_ids([ids[2]]), {ids[3]})

    def test_distinct_guids_do_not_pair_without_a_second_create(self):
        ids = self.add("windows_event_sysmon.xml", [
            sysmon(1), sysmon(5, ts=BASE + 10, guid="guid-b"),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), set())

    def test_weak_pairing_uses_latest_create_in_full_pid_timeline(self):
        ids = self.add("windows_event_security.xml", [
            security(4688), security(4689, ts=BASE + 100),
            security(4688, ts=BASE + 200),
            security(4689, ts=BASE + 300),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), {ids[1]})
        self.assertEqual(self.candidate_ids([ids[2]]), {ids[3]})

    def test_intervening_different_image_create_blocks_weak_old_instance(self):
        ids = self.add("windows_event_security.xml", [
            security(4688),
            security(4688, image=r"C:\Other\stage.exe", ts=BASE + 10),
            security(4689, ts=BASE + 20),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), set())

    def test_multiple_distinct_weak_terminations_are_ambiguous(self):
        ids = self.add("windows_event_security.xml", [
            security(4688), security(4689, ts=BASE + 10),
            security(4689, ts=BASE + 100),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), set())

    def test_known_identity_blocks_linking_to_intervening_unknown_create(self):
        ids = self.add("windows_event_sysmon.xml", [
            sysmon(1), sysmon(1, ts=BASE + 10, guid=""),
            sysmon(5, ts=BASE + 20),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), {ids[2]})

    def test_host_domain_and_full_image_path_are_not_collapsed(self):
        ids = self.add("windows_event_security.xml", [
            security(4688), security(4689, ts=BASE + 10, image=r"D:\Other\stage.exe"),
        ], host="HOST.alpha.test")
        self.add("windows_event_sysmon.xml", [
            sysmon(1), sysmon(5, ts=BASE + 10),
        ], host="HOST.beta.test")
        self.assertEqual(self.candidate_ids([ids[0]]), set())

    def test_linux_image_case_stays_distinct(self):
        ids = self.add("ecar.json", [
            ecar("CREATE", identity="", image="/bin/Task"),
            ecar("TERMINATE", identity="", image="/bin/task", ts=BASE + 10),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), set())

    def test_posix_backslash_filename_remains_case_sensitive(self):
        ids = self.add("ecar.json", [
            ecar("CREATE", identity="", image=r"/tmp/A\tool"),
            ecar("TERMINATE", identity="", image=r"/tmp/a\tool", ts=BASE + 10),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), set())
        self.assertEqual(complete._image(r"/tmp/A\tool"), r"/tmp/A\tool")
        self.assertEqual(
            complete._image(r"\\Server\Share\App.exe"),
            complete._image("//server/share/app.exe"),
        )

    def test_missing_and_zero_timestamps_never_link(self):
        ids = self.add("ecar.json", [
            ecar("CREATE"),
            ecar("TERMINATE", ts=None), ecar("TERMINATE", ts=0),
        ])
        self.assertEqual(self.candidate_ids([ids[0]]), set())
        self.assertEqual(self.candidate_ids([ids[1]]), set())
        for value in (None, 0, -1, "nan", float("inf"), float("-inf")):
            with self.subTest(value=value):
                self.assertIsNone(complete._time(value))

    def test_contradictory_stable_identity_with_another_pid_is_rejected(self):
        ids = self.add("ecar.json", [
            ecar("CREATE"), ecar("TERMINATE", ts=BASE + 10),
            ecar("CREATE", pid=200, ts=BASE + 1),
        ])
        candidates, report = self.candidates([ids[0]])
        self.assertEqual(candidates, [])
        self.assertEqual(report["invalid_identity_groups"], 1)

    def test_contradictory_stable_identity_image_or_time_is_rejected(self):
        for case, extra in (
            ("image", ecar("TERMINATE", image="/bin/other", ts=BASE + 10)),
            ("order", ecar("TERMINATE", ts=BASE - 10)),
            ("repeated_create", ecar("CREATE", ts=BASE + 100)),
            ("repeated_exit", ecar("TERMINATE", ts=BASE + 100)),
        ):
            with self.subTest(case=case):
                ids = self.add(f"{case}.json", [
                    ecar("CREATE", identity=case),
                    ecar("TERMINATE", identity=case, ts=BASE + 10),
                    extra.replace("instance-a", case),
                ], host=case)
                self.assertEqual(self.candidate_ids([ids[0]]), set())

    def test_cross_source_bridge_rejects_close_competing_instances(self):
        ec = self.add("ecar.json", [ecar("CREATE", image=WINDOWS_IMAGE)])
        self.add("windows_event_sysmon.xml", [
            sysmon(1, ts=BASE), sysmon(1, ts=BASE + 1, guid="guid-b"),
        ])
        self.assertEqual(self.candidate_ids(ec), set())

    def test_invalid_identity_still_counts_as_an_ambiguous_bridge_candidate(self):
        ec = self.add("ecar.json", [ecar("CREATE", image=WINDOWS_IMAGE)])
        self.add("windows_event_sysmon.xml", [
            sysmon(1), sysmon(1, ts=BASE + 1, guid="guid-b"),
            sysmon(1, ts=BASE + 100, guid="guid-b"),
        ])
        self.assertEqual(self.candidate_ids(ec), set())

    def test_transitive_bridge_does_not_merge_distinct_sysmon_instances(self):
        ec = self.add("ecar.json", [
            ecar("CREATE", image=WINDOWS_IMAGE),
            ecar("TERMINATE", image=WINDOWS_IMAGE, ts=BASE + 30),
        ])
        sy = self.add("windows_event_sysmon.xml", [
            sysmon(1), sysmon(5, ts=BASE + 10),
            sysmon(1, ts=BASE + 20, guid="guid-b"),
            sysmon(5, ts=BASE + 30, guid="guid-b"),
        ])
        candidates, report = self.candidates([ec[0]])
        self.assertEqual([node["id"] for node in candidates], [ec[1]])
        self.assertEqual(report["ambiguous_process_components"], 1)
        self.assertEqual(self.candidate_ids([sy[0]]), {sy[1]})
        self.assertEqual(self.candidate_ids([sy[2]]), {sy[3]})

    def test_transitive_bridge_does_not_merge_distinct_no_guid_instances(self):
        ec = self.add("ecar.json", [
            ecar("CREATE", image=WINDOWS_IMAGE),
            ecar("TERMINATE", image=WINDOWS_IMAGE, ts=BASE + 30),
        ])
        se = self.add("windows_event_security.xml", [
            security(4688), security(4689, ts=BASE + 10),
            security(4688, ts=BASE + 20), security(4689, ts=BASE + 30),
        ])
        candidates, report = self.candidates([ec[0]])
        self.assertEqual([node["id"] for node in candidates], [ec[1]])
        self.assertEqual(report["ambiguous_process_components"], 1)
        self.assertEqual(self.candidate_ids([se[0]]), {se[1]})
        self.assertEqual(self.candidate_ids([se[2]]), {se[3]})

    def test_non_lifecycle_record_does_not_anchor_pid_expansion(self):
        ids = self.add("ecar.json", [
            ecar("LOAD", kind="MODULE"), ecar("CREATE"),
            ecar("TERMINATE", ts=BASE + 10),
        ])
        candidates, report = self.candidates([ids[0]])
        self.assertEqual(candidates, [])
        self.assertEqual(report["scanned_records"], 0)
        self.assertEqual(report["ignored_selected_count"], 1)

    def test_successful_network_login_cross_source_counterpart(self):
        sy = self.add("windows_event_security.xml", [security_login()])
        ec = self.add("ecar.json", [ecar_login(ts=BASE + 2, user="domain\\ANALYST", session=74565)])
        candidates, report = self.candidates(sy)
        self.assertEqual([node["id"] for node in candidates], ec)
        self.assertEqual(candidates[0]["reason"], "login_cross_source")
        self.assertEqual(report["anchor_counts"], {"login": 1})
        self.assertEqual(self.candidate_ids(ec), set(sy))

    def test_login_mismatched_user_time_session_type_or_domain_is_rejected(self):
        for case, change in (
            ("user", {"user": "DOMAIN\\other"}),
            ("time", {"ts": BASE + 3}),
            ("session", {"session": "0x22345"}),
            ("type", {"kind": 10}),
            ("domain", {"user": "OTHER\\analyst"}),
            ("outcome", {"outcome": "FAILURE"}),
        ):
            with self.subTest(case=case):
                sy = self.add("windows_event_security.xml", [security_login()], host=case)
                self.add("ecar.json", [ecar_login(**change)], host=case)
                self.assertEqual(self.candidate_ids(sy), set())

    def test_login_missing_domain_requires_unambiguous_counterpart(self):
        ec = self.add("ecar.json", [ecar_login(user="analyst")])
        self.add("windows_event_security.xml", [
            security_login(domain="DOMAIN"), security_login(domain="OTHER"),
        ])
        self.assertEqual(self.candidate_ids(ec), set())

    def test_system_service_and_machine_logins_are_not_anchors(self):
        for case, changes in (
            ("system", {"user": "SYSTEM"}),
            ("machine", {"user": "computer$"}),
            ("service_type", {"kind": 5}),
            ("batch_type", {"kind": 4}),
            ("system_session", {"session": "0x3e7"}),
            ("service_domain", {"domain": "NT AUTHORITY"}),
        ):
            with self.subTest(case=case):
                ids = self.add("windows_event_security.xml", [security_login(**changes)], host=case)
                candidates, report = self.candidates(ids)
                self.assertEqual(candidates, [])
                self.assertEqual(report["anchor_counts"], {})

    def test_candidate_limit_reports_actual_total_and_overflow(self):
        ids = self.add("ecar.json", [
            ecar("CREATE"), ecar("TERMINATE", ts=BASE + 10),
            ecar("CREATE", pid=200, identity="instance-b"),
            ecar("TERMINATE", pid=200, identity="instance-b", ts=BASE + 10),
        ])
        candidates, report = self.candidates([ids[0], ids[2]], limit=1)
        self.assertEqual([node["id"] for node in candidates], [ids[1]])
        self.assertEqual(report["candidate_total"], 2)
        self.assertEqual(report["candidate_written"], 1)
        self.assertEqual(report["overflow"], 1)
        self.assertTrue(report["truncated"])

    def test_unknown_ids_and_empty_selection_report_without_scanning(self):
        candidates, report = self.candidates(["missing", "missing"])
        self.assertEqual(candidates, [])
        self.assertEqual(report["selected_ids"], 1)
        self.assertEqual(report["unknown_selected_ids"], ["missing"])
        self.assertEqual(report["scanned_records"], 0)
        self.assertEqual(self.candidates([])[0], [])

    def test_cli_preserves_answer_bytes_and_full_raw_and_ignores_tactic_only_ids(self):
        raw = ecar("TERMINATE", ts=BASE + 10, detail="x" * 3000)
        ids = self.add("ecar.json", [ecar("CREATE"), raw])
        extra = self.add("ecar.json", [
            ecar("CREATE", pid=200, identity="instance-b"),
            ecar("TERMINATE", pid=200, identity="instance-b", ts=BASE + 10),
        ])
        answer = self.answer([ids[0]], ta_physical_ids={"TA0002": [extra[0]]})
        original = answer.read_bytes()
        self.assertEqual(self.invoke(answer), 0)
        self.assertEqual(answer.read_bytes(), original)
        hits = self.root / "work" / "hits" / "completion.jsonl"
        candidates = [json.loads(line) for line in hits.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([node["id"] for node in candidates], [ids[1]])
        self.assertEqual(candidates[0]["raw"], raw)
        self.assertEqual(candidates[0]["n"], 2)
        self.assertEqual(candidates[0]["fp"], self.index[ids[1]]["filepath"])
        self.assertIn("label", candidates[0])
        report = json.loads((self.root / "work" / "completion.report.json").read_text(encoding="utf-8"))
        self.assertTrue(report["diagnostic_only"])
        self.assertEqual(report["candidate_written"], 1)

    def test_cli_safe_filenames_and_invalid_inputs(self):
        answer = self.answer([])
        cases = [
            ["--name", "../answer"], ["--name", "/tmp/answer"],
            ["--name", "."], ["--name", "a/b"],
            ["--max-candidates", "0"],
        ]
        for args in cases:
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    self.invoke(answer, *args)
                self.assertEqual(raised.exception.code, 2)
        for value in (None, "one-id", [1], {}):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.candidates(value)

    def test_cli_stdout_is_compact_and_keeps_larger_preview_on_disk(self):
        anchors = []
        for number in range(15):
            ids = self.add("ecar.json", [
                ecar("CREATE", pid=100 + number, identity=f"instance-{number}"),
                ecar("TERMINATE", pid=100 + number, identity=f"instance-{number}", ts=BASE + 10),
            ])
            anchors.append(ids[0])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(complete.main([self.scene, str(self.answer(anchors))]), 0)
        stdout = output.getvalue()
        self.assertEqual(stdout.count("\n"), 1)
        self.assertLess(len(stdout), 4096)
        self.assertEqual(len(json.loads(stdout)["preview"]), 6)
        report = json.loads(
            (self.root / "work" / "completion.report.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(report["preview"]), 12)
        self.assertEqual(report["candidate_total"], 15)

    def test_cli_rejects_overwriting_its_input_or_hardlink(self):
        answer = self.root / "work" / "hits" / "completion.jsonl"
        answer.parent.mkdir(parents=True)
        answer.write_text('{"physical_id_set": []}', encoding="utf-8")
        original = answer.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.invoke(answer)
        self.assertEqual(answer.read_bytes(), original)
        other = self.root / "hardlink.json"
        other.hardlink_to(answer)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.invoke(other)
        self.assertEqual(other.read_bytes(), original)

    def test_cli_missing_answer_is_reported_without_touching_existing_hits(self):
        hits = self.root / "work" / "hits" / "completion.jsonl"
        hits.parent.mkdir(parents=True)
        hits.write_text("existing results\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            self.invoke(self.root / "missing-answer.json")
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(hits.read_text(encoding="utf-8"), "existing results\n")

    def test_cli_refuses_report_path_as_input_answer(self):
        answer = self.root / "work" / "completion.report.json"
        answer.parent.mkdir(parents=True)
        answer.write_text('{"physical_id_set": []}', encoding="utf-8")
        original = answer.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.invoke(answer)
        self.assertEqual(answer.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
