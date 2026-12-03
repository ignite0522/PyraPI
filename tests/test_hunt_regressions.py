"""Synthetic hunt regressions; all fixtures stay inside temporary directories."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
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


logkit = load_module("hunt_regression_logkit", "logkit.py")
with mock.patch.dict(sys.modules, {"logkit": logkit}):
    hunt = load_module("hunt_regression_subject", "hunt.py")


def xml_event(values):
    data = "".join(
        f'<Data Name="{key}">{escape(str(value))}</Data>'
        for key, value in values.items()
    )
    return (
        "<Event><System><EventID>1</EventID>"
        '<TimeCreated SystemTime="2024-01-01T00:00:00.000000Z"/>'
        "<Computer>HOST-01.example.test</Computer>"
        f"</System><EventData>{data}</EventData></Event>"
    )


class HuntFixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pyrapi-hunt-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scene = "synthetic-scene"
        self.scene_root = self.root / "scenes" / self.scene
        self.scene_root.mkdir(parents=True)
        self.index = {}
        for subject, attribute, value in (
            (logkit, "WS", self.root),
            (logkit, "SCENES_DIR", self.root / "scenes"),
            (hunt, "HITS", self.root / "work" / "hits"),
        ):
            patcher = mock.patch.object(subject, attribute, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        logkit.drop_cache()
        self.addCleanup(logkit.drop_cache)
        self.rule = self.root / "select_all.py"
        self.rule.write_text(
            'def match(fp, raw, f):\n    return "selected"\n',
            encoding="utf-8",
        )

    def add_records(self, filepath, records):
        path = self.scene_root / filepath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(records) + "\n", encoding="utf-8")
        ids = []
        for number, _ in enumerate(records, 1):
            rid = f"pr-synthetic-{len(self.index) + 1:04d}"
            self.index[rid] = {"filepath": filepath, "linenumber": number}
            ids.append(rid)
        (self.scene_root / "Label_Index.json").write_text(
            json.dumps(self.index), encoding="utf-8"
        )
        logkit.drop_cache()
        return ids

    def invoke(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = hunt.main(list(args))
        self.assertEqual(result, 0)
        return output.getvalue()

    def select_all(self):
        return self.invoke("run", self.scene, str(self.rule))

    def export_ids(self, rule, pattern):
        path = self.root / "result.ids"
        self.invoke(
            "ids", self.scene, rule, "--grep", pattern, "--out", str(path)
        )
        return path.read_text(encoding="utf-8").splitlines()

    def seed(self, ids, tactic_ids=None):
        path = self.root / "draft.json"
        path.write_text(
            json.dumps(
                {
                    "physical_id_set": ids,
                    "ta_physical_ids": (
                        {"TA0002": tactic_ids} if tactic_ids else {}
                    ),
                }
            ),
            encoding="utf-8",
        )
        return self.invoke("seed", self.scene, str(path), "--name", "seeded")

    def write_hits(self, labels, raws=None):
        hunt.HITS.mkdir(parents=True, exist_ok=True)
        hits = [
            {
                "id": f"pr-hit-{i}",
                "fp": f"data/HOST-{i % 2}/events.log",
                "n": i + 1,
                "label": label,
                "raw": raws[i] if raws else "raw-marker",
            }
            for i, label in enumerate(labels)
        ]
        (hunt.HITS / "fixture.jsonl").write_text(
            "".join(json.dumps(hit) + "\n" for hit in hits), encoding="utf-8"
        )
        return hits

    @staticmethod
    def schema_details(output):
        return [line for line in output.splitlines() if " | f: " in line]

    def test_run_keeps_ids_and_can_grep_short_records(self):
        ids = self.add_records(
            "data/HOST-01/ecar.json",
            [
                json.dumps(
                    {
                        "object": "PROCESS",
                        "action": "CREATE",
                        "properties": {"command_line": command},
                    }
                )
                for command in ("alpha-marker", "beta-marker")
            ],
        )
        self.select_all()
        self.assertEqual(
            self.export_ids("select_all", "beta-marker"), [ids[1]]
        )

    def test_seed_keeps_tactic_only_ids_and_deduplicates(self):
        ids = self.add_records(
            "data/HOST-01/ecar.json",
            ['{"command":"alpha-marker"}', '{"command":"beta-marker"}'],
        )
        self.seed([ids[0], ids[0]], tactic_ids=[ids[0], ids[1]])
        self.assertEqual(self.export_ids("seeded", "marker"), ids)

    def test_peek_can_read_short_normalized_json_preview(self):
        ids = self.add_records(
            "data/HOST-01/ecar.json",
            [
                json.dumps(
                    {
                        "object": "PROCESS",
                        "action": "CREATE",
                        "properties": {"command_line": "short-marker"},
                    }
                )
            ],
        )
        self.select_all()
        output = self.invoke("peek", self.scene, "select_all")
        self.assertIn("command_line=short-marker", output)
        self.assertIn(ids[0], output)

    def test_run_grep_can_reach_xml_parent_after_2000_characters(self):
        marker = "parent-tail-marker"
        raw = xml_event(
            {
                "ProcessId": "256",
                "Padding": "x" * 2200,
                "ParentProcessId": "128",
                "ParentImage": rf"C:\Tools\{marker}.exe",
            }
        )
        ids = self.add_records(
            "data/HOST-01/windows_event_sysmon.xml", [raw]
        )
        self.assertGreater(raw.index(marker), 2000)
        self.assertEqual(logkit.record(self.scene, ids[0]), raw)
        self.select_all()
        self.assertEqual(self.export_ids("select_all", marker), ids)
        stored = json.loads((hunt.HITS / "select_all.jsonl").read_text())
        self.assertEqual(stored["raw"], raw)

    def test_seed_grep_can_reach_xml_parent_after_2000_characters(self):
        marker = "seeded-parent-marker"
        raw = xml_event(
            {"Padding": "x" * 2200, "ParentImage": rf"C:\Tools\{marker}.exe"}
        )
        ids = self.add_records(
            "data/HOST-01/windows_event_sysmon.xml", [raw]
        )
        self.assertGreater(raw.index(marker), 2000)
        self.seed(ids)
        self.assertEqual(self.export_ids("seeded", marker), ids)
        stored = json.loads((hunt.HITS / "seeded.jsonl").read_text())
        self.assertEqual(stored["raw"], raw)

    def test_peek_can_reach_long_json_tail_without_invalid_json_fallback(self):
        marker = "json-tail-marker"
        raw = json.dumps(
            {
                "object": "PROCESS",
                "action": "CREATE",
                "objectID": "x" * 2200,
                "properties": {"command_line": marker},
            }
        )
        self.add_records("data/HOST-01/ecar.json", [raw])
        self.assertGreater(raw.index(marker), 2000)
        self.select_all()
        output = self.invoke("peek", self.scene, "select_all")
        self.assertIn("command_line=" + marker, output)

    def test_small_schema_lists_all_event_types(self):
        self.add_records(
            "data/HOST-01/ecar.json",
            [
                json.dumps(
                    {
                        "object": "PROCESS",
                        "action": "CREATE",
                        "properties": {"command_line": "example"},
                    }
                ),
                json.dumps(
                    {
                        "object": "FILE",
                        "action": "READ",
                        "properties": {"file_path": "/tmp/example"},
                    }
                ),
            ],
        )
        output = self.invoke("schema", self.scene)
        self.assertIn("ecar|PROCESS/CREATE", output)
        self.assertIn("ecar|FILE/READ", output)

    def test_large_schema_does_not_hide_the_only_rare_source(self):
        records = []
        for number in range(20):
            raw = json.dumps(
                {
                    "object": "PROCESS",
                    "action": f"SYNTHETIC_{number:02d}",
                    "properties": {
                        **{f"detail_{key}": "x" * 40 for key in range(6)},
                        "command_line": "background",
                    },
                }
            )
            records.extend([raw, raw])
        self.add_records("data/HOST-01/ecar.json", records)
        self.add_records(
            "data/SENSOR-01/x509.json",
            [
                json.dumps(
                    {
                        "ts": 1704067200.0,
                        "certificate.subject": "CN=example.test",
                        "certificate.issuer": "CN=fixture-authority",
                    }
                )
            ],
        )
        output = self.invoke("schema", self.scene)
        self.assertIn("zeek:x509|x509", output)
        self.assertLess(output.index("zeek:x509|x509"), output.index("字段详情"))
        self.assertEqual(len(self.schema_details(output)), 8)
        self.assertLessEqual(len(output), hunt.CAP)

    def test_schema_source_and_event_filters_are_exact(self):
        self.add_records(
            "data/HOST-01/ecar.json",
            [
                '{"object":"PROCESS","action":"CREATE","properties":{"command_line":"one"}}',
                '{"object":"PROCESS","action":"CREATE_EXTRA","properties":{"command_line":"two"}}',
                '{"object":"FILE","action":"READ","properties":{"file_path":"/tmp/three"}}',
            ],
        )
        self.add_records("data/SENSOR-01/x509.json", ['{"ts":1704067200}'])
        output = self.invoke(
            "schema", self.scene, "--source", "ecar", "--event", "PROCESS/CREATE"
        )
        self.assertIn("ecar|PROCESS/CREATE", output)
        self.assertNotIn("CREATE_EXTRA", output)
        self.assertNotIn("FILE/READ", output)
        self.assertNotIn("zeek:x509", output)
        self.assertEqual(len(self.schema_details(output)), 1)

    def test_schema_paginates_after_filters_with_stable_ties(self):
        self.add_records(
            "data/HOST-01/ecar.json",
            [
                json.dumps({"object": "FILE", "action": action})
                for action in ("C", "A", "B")
            ],
        )
        self.add_records("data/SENSOR-01/x509.json", ['{"ts":1704067200}'])
        details = []
        for offset in range(3):
            output = self.invoke(
                "schema", self.scene, "--source", "ecar",
                "--offset", str(offset), "--limit", "1",
            )
            self.assertIn("匹配 3 类", output)
            page = self.schema_details(output)
            self.assertEqual(len(page), 1)
            details.extend(page)
        self.assertIn("ecar|FILE/A", details[0])
        self.assertIn("ecar|FILE/B", details[1])
        self.assertIn("ecar|FILE/C", details[2])

    def test_schema_bare_composes_with_source_filter(self):
        self.add_records(
            "data/HOST-01/ecar.json",
            [
                '{"object":"MYSTERY","action":"BARE","properties":{"detail":"value"}}',
                '{"object":"FILE","action":"READ","properties":{"file_path":"/tmp/file"}}',
            ],
        )
        output = self.invoke("schema", self.scene, "--source", "ecar", "--bare")
        details = self.schema_details(output)
        self.assertEqual(len(details), 1)
        self.assertIn("MYSTERY/BARE", details[0])
        self.assertNotIn("FILE/READ", output)

    def test_schema_empty_filter_and_past_end_page(self):
        self.add_records("data/HOST-01/ecar.json", ['{"object":"FILE","action":"READ"}'])
        empty = self.invoke("schema", self.scene, "--source", "missing")
        self.assertIn("匹配 0 类", empty)
        self.assertEqual(self.schema_details(empty), [])
        past_end = self.invoke("schema", self.scene, "--offset", "5")
        self.assertIn("匹配 1 类", past_end)
        self.assertIn("本页 0 类", past_end)
        self.assertEqual(self.schema_details(past_end), [])

    def test_labels_filter_names_then_paginate_and_count_all_matches(self):
        self.write_hits(
            ["HOST-A|login", "HOST-A|login", "HOST-A|login-extra",
             "HOST-A|logout", "HOST-B|login", "HOST-B|login", "HOST-B|login"]
        )
        output = self.invoke(
            "labels", self.scene, "fixture",
            "--label", "host-a", "--grep", r"\|login",
            "--offset", "1", "--limit", "1",
        )
        self.assertIn("共 4 个 label / 7 条", output)
        self.assertIn("匹配 2 个 label / 3 条", output)
        self.assertIn("本页 1 个", output)
        self.assertIn("HOST-A|login-extra", output)
        self.assertNotIn("HOST-A|logout", output)
        self.assertNotIn("HOST-B|login", output)

    def test_labels_regex_does_not_match_raw_contents(self):
        self.write_hits(["alpha", "beta"])
        output = self.invoke("labels", self.scene, "fixture", "--grep", "raw-marker")
        self.assertIn("匹配 0 个 label / 0 条", output)

    def test_labels_sort_ties_deterministically_and_support_past_end(self):
        self.write_hits(["gamma", "alpha", "beta"])
        output = self.invoke(
            "labels", self.scene, "fixture", "--offset", "1", "--limit", "1"
        )
        self.assertIn("beta", output)
        self.assertNotIn("alpha", output)
        self.assertNotIn("gamma", output)
        self.assertIn("下一页 --offset 2 --limit 1", output)
        past_end = self.invoke("labels", self.scene, "fixture", "--offset", "10")
        self.assertIn("匹配 3 个 label / 3 条", past_end)
        self.assertIn("本页 0 个", past_end)

    def test_long_label_pages_do_not_skip_rows_at_the_output_cap(self):
        labels = [f"label-{i:03d}-" + "x" * 150 for i in range(40)]
        self.write_hits(labels)
        offset, observed = 0, []
        for _ in range(40):
            output = self.invoke(
                "labels", self.scene, "fixture", "--offset", str(offset), "--limit", "30"
            )
            page = re.findall(r"^\s*\d+\.\s+\d+ \| (.*)$", output, re.M)
            self.assertTrue(page)
            self.assertIn(f"本页 {len(page)} 个", output)
            self.assertLessEqual(len(output), hunt.CAP)
            observed.extend(page)
            continuation = re.search(r"下一页 --offset (\d+)", output)
            if not continuation:
                break
            self.assertEqual(int(continuation.group(1)), offset + len(page))
            offset = int(continuation.group(1))
        self.assertEqual(observed, labels)

    def test_large_schema_pages_do_not_skip_rows_at_the_output_cap(self):
        self.add_records(
            "data/HOST-01/ecar.json",
            [
                json.dumps(
                    {"object": "FILE", "action": f"TYPE_{i:03d}",
                     "properties": {"detail_a": "x" * 40, "detail_b": "y" * 40}}
                )
                for i in range(60)
            ],
        )
        offset, observed = 0, []
        for _ in range(60):
            output = self.invoke(
                "schema", self.scene, "--offset", str(offset), "--limit", "50"
            )
            page = self.schema_details(output)
            self.assertTrue(page)
            self.assertIn(f"本页 {len(page)} 类", output)
            self.assertLessEqual(len(output), hunt.CAP)
            observed.extend(re.search(r"ecar\|FILE/(TYPE_\d+)", row).group(1) for row in page)
            continuation = re.search(r"下一页 --offset (\d+)", output)
            if not continuation:
                break
            self.assertEqual(int(continuation.group(1)), offset + len(page))
            offset = int(continuation.group(1))
        self.assertEqual(observed, [f"TYPE_{i:03d}" for i in range(60)])

    def test_peek_and_ids_keep_exact_labels_and_raw_regex(self):
        hits = self.write_hits(
            ["alpha", "alpha-extra", "raw-marker"],
            ["content-marker", "content-marker", "no-match"],
        )
        output = self.invoke(
            "peek", self.scene, "fixture",
            "--label", "alpha", "--grep", "content-marker",
        )
        self.assertIn(hits[0]["id"], output)
        self.assertNotIn(hits[1]["id"], output)
        path = self.root / "exact.ids"
        self.invoke(
            "ids", self.scene, "fixture", "--label", "alpha",
            "--grep", "content-marker", "--out", str(path),
        )
        self.assertEqual(path.read_text().splitlines(), [hits[0]["id"]])
        self.assertEqual(self.export_ids("fixture", "raw-marker"), [])

    def test_peek_offset_applies_after_filtering_and_displays_correct_id(self):
        hits = self.write_hits(
            ["skip", "keep", "keep", "keep", "keep"],
            ["MATCH", "MATCH first", "nope", "MATCH second", "MATCH third"],
        )
        output = self.invoke(
            "peek", self.scene, "fixture", "--label", "keep", "--grep", "match",
            "--offset", "1", "--n", "1",
        )
        self.assertIn("共 3 条匹配", output)
        self.assertIn(hits[3]["id"], output)
        for i in (0, 1, 2, 4):
            self.assertNotIn(hits[i]["id"], output)

    def test_peek_past_end_keeps_total_count(self):
        self.write_hits(["one", "two"])
        output = self.invoke("peek", self.scene, "fixture", "--offset", "5")
        self.assertIn("共 2 条匹配", output)
        self.assertIn("本页 0 条", output)
        self.assertNotIn("pr-hit-", output)

    def test_peek_continuation_tracks_only_displayed_ids(self):
        hits = self.write_hits(["selected"] * 20, ["x" * 500] * 20)
        offset, observed = 0, []
        for _ in range(20):
            output = self.invoke(
                "peek", self.scene, "fixture", "--offset", str(offset),
                "--n", "20", "--width", "500",
            )
            page = re.findall(r"^(pr-hit-\d+) ", output, re.M)
            self.assertTrue(page)
            self.assertIn(f"本页 {len(page)} 条", output)
            self.assertLessEqual(len(output), hunt.CAP)
            observed.extend(page)
            continuation = re.search(r"下一页 --offset (\d+)", output)
            if not continuation:
                break
            self.assertEqual(int(continuation.group(1)), offset + len(page))
            offset = int(continuation.group(1))
        self.assertEqual(observed, [hit["id"] for hit in hits])

    def test_full_raw_stays_on_disk_while_display_remains_capped(self):
        raw = json.dumps(
            {"object": "PROCESS", "action": "CREATE",
             "properties": {"command_line": "x" * 12000}}
        )
        ids = self.add_records("data/HOST-01/ecar.json", [raw])
        run_output = self.invoke(
            "run", self.scene, str(self.rule), "--width", "15000"
        )
        seed_output = self.seed(ids)
        peek_output = self.invoke(
            "peek", self.scene, "select_all", "--width", "15000"
        )
        for output in (run_output, seed_output, peek_output):
            self.assertLessEqual(len(output), hunt.CAP + 150)
            self.assertNotIn("x" * 5000, output)
        for name in ("select_all", "seeded"):
            stored = json.loads((hunt.HITS / f"{name}.jsonl").read_text())
            self.assertEqual(stored["raw"], raw)

    def test_high_label_cardinality_warns_before_summary_is_truncated(self):
        self.rule.write_text(
            'def match(fp, raw, f):\n    return f.get("cmd")\n', encoding="utf-8"
        )
        self.add_records(
            "data/HOST-01/ecar.json",
            [
                json.dumps(
                    {"object": "PROCESS", "action": "CREATE",
                     "properties": {"command_line": f"HOST|label-{i:03d}"}}
                )
                for i in range(65)
            ],
        )
        output = self.select_all()
        self.assertIn("label 过多（65 个）", output)
        self.assertIn(f"labels {self.scene} select_all", output)
        self.assertLess(output.index("label 过多"), output.index("最多的 label"))
        self.assertLessEqual(len(output), hunt.CAP + 150)

    def test_new_pagination_arguments_reject_invalid_ranges(self):
        cases = [
            ("schema", self.scene, "--offset", "-1"),
            ("schema", self.scene, "--limit", "0"),
            ("schema", self.scene, "--limit", "-1"),
            ("labels", self.scene, "fixture", "--offset", "-1"),
            ("labels", self.scene, "fixture", "--limit", "0"),
            ("peek", self.scene, "fixture", "--offset", "-1"),
        ]
        for args in cases:
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    hunt.main(list(args))
                self.assertEqual(error.exception.code, 2)


class OutputBudgetTests(unittest.TestCase):
    def test_truncation_stops_later_output(self):
        stream = io.StringIO()
        output = hunt.Out(cap=64)
        with contextlib.redirect_stdout(stream):
            output("x" * 100)
            output("must-not-be-printed")
        lines = stream.getvalue().splitlines()
        self.assertEqual(lines[0], "x" * 64)
        self.assertTrue(output.cut)
        self.assertNotIn("must-not-be-printed", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
