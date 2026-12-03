"""Synthetic answer-builder checks: PI selects evidence, the helper keeps IDs."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from xml.sax.saxutils import escape


WORKSPACE = Path(__file__).resolve().parents[1] / "submission_agent" / "workspace"


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, WORKSPACE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


logkit = load_module("answer_test_logkit", "logkit.py")
with mock.patch.dict(sys.modules, {"logkit": logkit}):
    answer = load_module("answer_test_subject", "answer.py")


def xml(image):
    return (
        "<Event>\n<System>\n<EventID>1</EventID>\n"
        '<TimeCreated SystemTime="2024-01-01T00:00:00Z"/>\n'
        "</System>\n<EventData>\n"
        f'<Data Name="Image">{escape(image)}</Data>\n'
        '<Data Name="ProcessId">123</Data>\n'
        "</EventData>\n</Event>"
    )


def ecar(image):
    return json.dumps({
        "object": "PROCESS", "action": "CREATE",
        "properties": {"image_path": image, "pid": 123},
    })


class AnswerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pyrapi-answer-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scene = "synthetic-scene"
        self.scene_root = self.root / "scenes" / self.scene
        self.scene_root.mkdir(parents=True)
        self.index = {}
        (self.scene_root / "Label_Index.json").write_text("{}", encoding="utf-8")
        for attribute, value in (("WS", self.root), ("SCENES_DIR", self.root / "scenes")):
            patcher = mock.patch.object(logkit, attribute, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        logkit.drop_cache()
        self.addCleanup(logkit.drop_cache)
        self.output = self.root / "answers" / (self.scene + ".json")
        self.report_path = self.root / "work" / "answer.report.json"

    def add(self, filename, records):
        filepath = f"data/HOST/{filename}"
        path = self.scene_root / filepath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(records) + "\n", encoding="utf-8")
        ids = []
        for number, _ in enumerate(records, 1):
            rid = f"pr-synthetic-{len(self.index) + 1:04d}"
            self.index[rid] = {"filepath": filepath, "linenumber": number}
            ids.append(rid)
        self.update_index()
        return ids

    def update_index(self):
        (self.scene_root / "Label_Index.json").write_text(json.dumps(self.index), encoding="utf-8")
        logkit.drop_cache()

    def write_json(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def write_rule(self, body):
        path = self.root / "work" / "rules" / "keep.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("def match(fp, raw, f):\n" + body, encoding="utf-8")
        return "work/rules/keep.py"

    def make_output(self, ids, tactics=None):
        return self.write_json(
            f"answers/{self.scene}.json",
            {"physical_id_set": ids, "ta_physical_ids": tactics or {}},
        )

    def invoke(self, manifest, *options):
        self.write_json("work/answer.manifest.json", manifest)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = answer.main([self.scene, "work/answer.manifest.json", *options])
        return status, stdout.getvalue(), stderr.getvalue()

    def assert_preserved(self, manifest, fragment):
        before = self.output.read_bytes()
        status, _, error = self.invoke(manifest)
        self.assertEqual(status, 2)
        self.assertIn(fragment, error)
        self.assertEqual(self.output.read_bytes(), before)

    def test_xml_logical_event_numbers_are_not_physical_line_numbers(self):
        ids = self.add("windows_event_sysmon.xml", [
            xml(r"C:\Tools\first.exe"), xml(r"C:\Tools\A&B.exe"),
        ])
        records = answer.load_records(self.scene, ids[::-1] + ids)
        self.assertEqual([record["id"] for record in records], ids[::-1])
        self.assertEqual([record["n"] for record in records], [2, 1])
        self.assertEqual(records[0]["f"]["image"], r"C:\Tools\A&B.exe")
        self.assertIn("&amp;", records[0]["raw"])
        self.assertEqual(
            answer.select_ids(self.scene, ids, lambda fp, raw, f: f.get("image") == r"C:\Tools\A&B.exe"),
            [ids[1]],
        )

    def test_bash_timestamp_groups_are_not_physical_lines(self):
        ids = self.add("users/analyst.bash_history", [
            "#1700000000\nprintf first\nprintf second",
            "#1700000001\ncat /tmp/result",
        ])
        records = answer.load_records(self.scene, ids)
        self.assertEqual(records[0]["f"]["cmd"], "printf first; printf second")
        self.assertEqual(records[1]["n"], 2)
        self.assertEqual(
            answer.select_ids(self.scene, ids, lambda fp, raw, f: f.get("cmd") == "cat /tmp/result"),
            [ids[1]],
        )

    def test_json_escaped_paths_are_selected_through_normalized_fields(self):
        image = r"C:\Tools\stage.exe"
        ids = self.add("ecar.json", [ecar(r"C:\Tools\other.exe"), ecar(image)])
        self.assertNotIn(image, answer.load_records(self.scene, [ids[1]])[0]["raw"])
        rule = self.write_rule('    return f.get("image") == r"C:\\Tools\\stage.exe"\n')
        doc, audit = answer.build_answer(self.scene, {
            "add": [{"ids": ids, "rule": rule}], "expect_total": 1,
        })
        self.assertEqual(doc["physical_id_set"], [ids[1]])
        self.assertEqual(audit["sources"][0]["filtered_out_ids"], [ids[0]])

    def test_hits_reload_canonical_records_and_ignore_stale_raw_and_numbers(self):
        ids = self.add("windows_event_sysmon.xml", [xml(r"C:\Tools\first.exe"), xml(r"C:\Tools\target.exe")])
        path = self.root / "work" / "hits" / "source.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({
            "id": ids[1], "fp": "wrong-file", "n": 99,
            "raw": "stale or truncated preview",
        }) + "\n", encoding="utf-8")
        rule = self.write_rule('    return f.get("image") == r"C:\\Tools\\target.exe"\n')
        doc, audit = answer.build_answer(self.scene, {"add": [{"hits": "source", "rule": rule}]})
        self.assertEqual(doc["physical_id_set"], [ids[1]])
        self.assertEqual(audit["sources"][0]["kind"], "hits")

    def test_ids_file_and_duplicates_keep_first_order_and_report_deduplication(self):
        ids = self.add("ecar.json", [ecar("/bin/one"), ecar("/bin/two")])
        path = self.root / "work" / "selected.ids"
        path.parent.mkdir(parents=True)
        path.write_text("\n".join([ids[1], ids[0], ids[1]]) + "\n", encoding="utf-8")
        doc, audit = answer.build_answer(self.scene, {
            "add": [{"ids_file": "work/selected.ids"}, {"ids": [ids[0]]}],
            "ta_physical_ids": {"TA0002": [ids[1], ids[0], ids[1]]},
        })
        self.assertEqual(doc["physical_id_set"], ids[::-1])
        self.assertEqual(doc["ta_physical_ids"]["TA0002"], ids[::-1])
        self.assertEqual(audit["sources"][0]["duplicate_occurrences"], 1)
        self.assertEqual(audit["duplicate_occurrences"]["add_sources_overlap"], 1)
        self.assertEqual(audit["duplicate_occurrences"]["tactics"], {"TA0002": 1})

    def test_base_add_remove_and_explicit_complete_tactic_replacement(self):
        ids = self.add("ecar.json", [ecar(f"/bin/{i}") for i in range(3)])
        self.make_output(ids[:2], {"TA0002": [ids[0]], "TA0007": [ids[1]]})
        doc, audit = answer.build_answer(self.scene, {
            "base": f"answers/{self.scene}.json",
            "add": [{"ids": [ids[2]]}], "remove": [{"ids": [ids[0]]}],
            "ta_physical_ids": {"TA0007": [ids[2], ids[1]]}, "expect_total": 2,
        })
        self.assertEqual(doc["physical_id_set"], ids[1:])
        self.assertEqual(doc["ta_physical_ids"], {"TA0007": [ids[2], ids[1]]})
        self.assertEqual(audit["added_ids"], [ids[2]])
        self.assertEqual(audit["removed_ids"], [ids[0]])

    def test_tactics_inherit_without_reordering_or_rebinding(self):
        ids = self.add("ecar.json", [ecar(f"/bin/{i}") for i in range(3)])
        self.make_output(ids, {"TA0002": [ids[2], ids[0], ids[1]]})
        doc, _ = answer.build_answer(self.scene, {"base": f"answers/{self.scene}.json"})
        self.assertEqual(doc["ta_physical_ids"]["TA0002"], [ids[2], ids[0], ids[1]])

    def test_unknown_ids_fail_even_when_rule_would_filter_them_out(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        rule = self.write_rule("    return False\n")
        self.assert_preserved({"add": [{"ids": ["missing"], "rule": rule}]}, "unknown IDs")

    def test_missing_indexed_record_fails_without_overwriting_previous_answer(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        missing = "pr-missing-record"
        self.index[missing] = {"filepath": "data/HOST/ecar.json", "linenumber": 2}
        self.update_index()
        self.assert_preserved({"add": [{"ids": [missing]}]}, "missing from source")

    def test_missing_source_file_fails_without_overwriting_previous_answer(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        (self.scene_root / "data/HOST/ecar.json").unlink()
        self.assert_preserved({"add": [{"ids": ids}]}, "No such file")

    def test_missing_record_aliased_in_index_cannot_be_silently_dropped(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.index["pr-alias"] = dict(self.index[ids[0]])
        self.update_index()
        with self.assertRaisesRegex(ValueError, "missing from source"):
            answer.load_records(self.scene, ids + ["pr-alias"])

    def test_invalid_logical_number_rejected(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        for value in (0, -1, True, 1.5, None, "not-a-number"):
            with self.subTest(value=value):
                self.index[ids[0]]["linenumber"] = value
                self.update_index()
                with self.assertRaisesRegex(ValueError, "logical record number"):
                    answer.load_records(self.scene, ids)

    def test_tactic_id_outside_physical_set_is_not_added_automatically(self):
        ids = self.add("ecar.json", [ecar("/bin/one"), ecar("/bin/two")])
        self.make_output([ids[0]])
        self.assert_preserved({
            "add": [{"ids": [ids[0]]}], "ta_physical_ids": {"TA0002": [ids[1]]},
        }, "never adds tactical IDs")

    def test_more_than_three_distinct_tactic_candidates_are_not_truncated(self):
        ids = self.add("ecar.json", [ecar(f"/bin/{i}") for i in range(4)])
        self.make_output(ids)
        self.assert_preserved({
            "add": [{"ids": ids}], "ta_physical_ids": {"TA0002": ids},
        }, "explicitly choose at most 3")

    def test_duplicate_tactic_candidates_are_collapsed_before_three_limit(self):
        ids = self.add("ecar.json", [ecar(f"/bin/{i}") for i in range(3)])
        doc, _ = answer.build_answer(self.scene, {
            "add": [{"ids": ids}], "ta_physical_ids": {"TA0002": [ids[2], ids[0], ids[2], ids[1]]},
        })
        self.assertEqual(doc["ta_physical_ids"]["TA0002"], [ids[2], ids[0], ids[1]])

    def test_tactic_map_validation(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        for value in ([], {"BAD": ids}, {"TA0002": []}, {"TA0002": ids[0]}, {"TA0002": [None]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                answer.build_answer(self.scene, {"add": [{"ids": ids}], "ta_physical_ids": value})

    def test_removing_tactical_id_requires_explicit_tactic_update(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids, {"TA0002": ids})
        self.assert_preserved({
            "base": f"answers/{self.scene}.json", "remove": [{"ids": ids}],
        }, "absent from final")

    def test_absent_removals_and_conflicting_add_remove_fail(self):
        ids = self.add("ecar.json", [ecar("/bin/one"), ecar("/bin/two")])
        self.make_output([ids[0]])
        base = f"answers/{self.scene}.json"
        self.assert_preserved({"base": base, "remove": [{"ids": [ids[1]]}]}, "not present in base")
        self.assert_preserved({
            "base": base, "add": [{"ids": [ids[0]]}], "remove": [{"ids": [ids[0]]}],
        }, "both add and remove")

    def test_expect_total_and_invalid_type_are_assertions_not_truncation(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        for expected in (0, 2, -1, True, "1"):
            with self.subTest(expected=expected):
                self.assert_preserved({"add": [{"ids": ids}], "expect_total": expected}, "expect_total")

    def test_runner_limit_rejects_401_ids_without_truncating_and_accepts_400(self):
        ids = self.add("ecar.json", [ecar(f"/bin/task{i}") for i in range(401)])
        self.make_output(ids[:1])
        self.assert_preserved({"add": [{"ids": ids}]}, "runner limit is 400")
        document, _ = answer.build_answer(self.scene, {"add": [{"ids": ids[:400]}]})
        self.assertEqual(document["physical_id_set"], ids[:400])

    def test_rule_exception_and_non_boolean_result_fail_without_partial_selection(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        for body in ("    raise RuntimeError('broken rule')\n", "    return [True]\n"):
            with self.subTest(body=body):
                rule = self.write_rule(body)
                self.assert_preserved({"add": [{"ids": ids, "rule": rule}]}, "match failed")

    def test_rules_cannot_mutate_fields_seen_by_subsequent_selectors(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        rule = self.write_rule('    f["image"] = "/wrong"\n    return False\n')
        keep = self.root / "work" / "rules" / "second.py"
        keep.write_text('def match(fp, raw, f):\n    return f["image"] == "/bin/task"\n', encoding="utf-8")
        doc, _ = answer.build_answer(self.scene, {"add": [
            {"ids": ids, "rule": rule}, {"ids": ids, "rule": "work/rules/second.py"},
        ]})
        self.assertEqual(doc["physical_id_set"], ids)

    def test_same_size_rule_edit_with_same_timestamp_does_not_reuse_stale_bytecode(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        rule = self.write_rule("    return True\n")
        path = self.root / rule
        stamp = path.stat()
        manifest = {"add": [{"ids": ids, "rule": rule}]}
        self.assertEqual(answer.build_answer(self.scene, manifest)[0]["physical_id_set"], ids)
        path.write_text("def match(fp, raw, f):\n    return None\n", encoding="utf-8")
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertEqual(answer.build_answer(self.scene, manifest)[0]["physical_id_set"], [])

    def test_blank_ids_file_lines_are_not_silently_skipped(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        path = self.root / "selected.ids"
        path.write_text(ids[0] + "\n\n" + ids[0] + "\n", encoding="utf-8")
        self.assert_preserved({"add": [{"ids_file": "selected.ids"}]}, "non-empty")

    def test_bad_source_schema_or_hits_without_rule_rejected(self):
        for source in ({}, {"ids": [], "hits": "x"}, {"ids": [], "typo": 1}, {"hits": "../x"}, {"hits": "x"}):
            with self.subTest(source=source), self.assertRaises(ValueError):
                answer.build_answer(self.scene, {"add": [source]})

    def test_duplicate_json_keys_fail_without_overwriting(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        path = self.root / "work" / "answer.manifest.json"
        path.parent.mkdir(parents=True)
        path.write_text('{"add":[],"add":[]}', encoding="utf-8")
        before = self.output.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(answer.main([self.scene, "work/answer.manifest.json"]), 2)
        self.assertEqual(self.output.read_bytes(), before)

    def test_empty_answer_allowed_but_runner_warning_is_explicit(self):
        doc, report = answer.build_answer(self.scene, {"expect_total": 0})
        self.assertEqual(doc, {"physical_id_set": [], "ta_physical_ids": {}})
        self.assertIn("runner", report["warnings"][0])

    def test_publish_preserves_exact_tactic_order_and_writes_audit_first(self):
        ids = self.add("ecar.json", [ecar(f"/bin/{i}") for i in range(3)])
        self.make_output(ids[:2])
        real_replace = os.replace
        observed = []

        def replace(source, destination):
            if Path(destination) == self.output:
                observed.append(json.loads(self.report_path.read_text(encoding="utf-8")))
            return real_replace(source, destination)

        with mock.patch.object(answer.os, "replace", side_effect=replace):
            status, stdout, _ = self.invoke({
                "base": f"answers/{self.scene}.json",
                "add": [{"ids": [ids[2]]}], "remove": [{"ids": [ids[0]]}],
                "ta_physical_ids": {"TA0002": [ids[2], ids[1]]},
            })
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stdout)["status"], "published")
        doc = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(doc["ta_physical_ids"]["TA0002"], [ids[2], ids[1]])
        self.assertEqual(observed[0]["added_ids"], [ids[2]])
        self.assertEqual(observed[0]["removed_ids"], [ids[0]])
        self.assertEqual(observed[0]["publication_delta"]["removed_ids"], [ids[0]])

    def test_dry_run_writes_audit_but_leaves_answer_unchanged(self):
        ids = self.add("ecar.json", [ecar("/bin/one"), ecar("/bin/two")])
        self.make_output([ids[0]])
        before = self.output.read_bytes()
        status, stdout, _ = self.invoke({"add": [{"ids": [ids[1]]}]}, "--dry-run")
        self.assertEqual(status, 0)
        self.assertEqual(self.output.read_bytes(), before)
        self.assertEqual(json.loads(stdout)["status"], "dry_run")
        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["publication_delta"]["removed_ids"], [ids[0]])

    def test_atomic_replace_failure_preserves_old_answer_and_cleans_temporary_files(self):
        ids = self.add("ecar.json", [ecar("/bin/one"), ecar("/bin/two")])
        self.make_output([ids[0]])
        before = self.output.read_bytes()
        real_replace = os.replace

        def replace(source, destination):
            if Path(destination) == self.output:
                raise OSError("simulated atomic replace failure")
            return real_replace(source, destination)

        with mock.patch.object(answer.os, "replace", side_effect=replace):
            status, _, error = self.invoke({"add": [{"ids": [ids[1]]}]})
        self.assertEqual(status, 2)
        self.assertIn("simulated", error)
        self.assertEqual(self.output.read_bytes(), before)
        self.assertEqual(list(self.output.parent.glob("*.tmp")), [])

    def test_audit_write_failure_prevents_answer_publication(self):
        ids = self.add("ecar.json", [ecar("/bin/one"), ecar("/bin/two")])
        self.make_output([ids[0]])
        before = self.output.read_bytes()
        with mock.patch.object(answer.os, "replace", side_effect=OSError("audit cannot be saved")):
            status, _, _ = self.invoke({"add": [{"ids": [ids[1]]}]})
        self.assertEqual(status, 2)
        self.assertEqual(self.output.read_bytes(), before)

    def test_output_cannot_overwrite_manifest_report_or_input_data(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        targets = [
            "work/answer.manifest.json", "work/answer.report.json",
            f"scenes/{self.scene}/data/HOST/ecar.json",
            f"scenes/{self.scene}/Label_Index.json",
        ]
        for target in targets:
            with self.subTest(target=target):
                status, _, error = self.invoke({"add": [{"ids": ids}]}, "--out", target)
                self.assertEqual(status, 2)
                self.assertTrue(
                    "overwrite input" in error or "different files" in error or "inside workspace" in error
                )

    def test_invalid_previous_output_can_be_rebuilt_without_base(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        for text in ('{"physical_id_set":', "[]", '{"physical_id_set":null}'):
            with self.subTest(text=text):
                self.output.write_text(text, encoding="utf-8")
                status, _, error = self.invoke({"add": [{"ids": ids}]})
                self.assertEqual(status, 0, error)
                self.assertEqual(json.loads(self.output.read_text())["physical_id_set"], ids)
                report = json.loads(self.report_path.read_text())
                self.assertFalse(report["publication_delta"]["comparison_available"])
                self.assertIsNone(report["publication_delta"]["removed_ids"])
                self.assertIn("invalid", report["warnings"][0])

    def test_invalid_explicit_base_is_not_rebuilt_silently(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        self.make_output(ids)
        self.output.write_text('{"physical_id_set":', encoding="utf-8")
        self.assert_preserved({
            "base": f"answers/{self.scene}.json", "add": [{"ids": ids}],
        }, "no answer was published")

    def test_output_is_confined_to_json_in_work_or_answers(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        for target in ("answer.py", "work/rules/keep.py", "work/../../outside.json", "answer.json"):
            with self.subTest(target=target):
                status, _, error = self.invoke({"add": [{"ids": ids}]}, "--out", target)
                self.assertEqual(status, 2)
                self.assertIn("inside workspace", error)
        status, _, _ = self.invoke({"add": [{"ids": ids}]}, "--out", "work/draft.json")
        self.assertEqual(status, 0)

    def test_output_cannot_follow_symlink_outside_workspace(self):
        ids = self.add("ecar.json", [ecar("/bin/task")])
        with tempfile.TemporaryDirectory() as directory:
            outside = Path(directory) / "valuable.json"
            outside.write_text("old data", encoding="utf-8")
            target = self.root / "work" / "link.json"
            target.parent.mkdir(parents=True)
            target.symlink_to(outside)
            status, _, _ = self.invoke({"add": [{"ids": ids}]}, "--out", "work/link.json")
            self.assertEqual(status, 2)
            self.assertEqual(outside.read_text(), "old data")


if __name__ == "__main__":
    unittest.main()
