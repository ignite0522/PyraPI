"""Semantic checks for native synthetic telemetry and collector perturbations."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import generate_synthetic as core
import generate_synthetic_v2 as native
import synthetic_background as background
import validate_synthetic as validator


def fields(raw):
    node = ET.fromstring(raw)
    return {item.attrib["Name"]: item.text or "" for item in node.iter() if item.tag.endswith("}Data")}


def process(t=1):
    return {"kind": "process", "host": "ws", "t": t, "pid": 7000, "ppid": 1220,
            "image": r"C:\Windows\System32\cmd.exe", "parent": r"C:\Windows\explorer.exe",
            "cmd": "cmd.exe /q", "user": "operator", "step": None, "ta": []}


class NativeCollectorTests(unittest.TestCase):
    def test_labels_cannot_change_record_bytes(self):
        env = native.NativeEnvironment(1, 1234)
        normal = process()
        renderer = core.Renderer(env, [normal])
        self.assertEqual(renderer.render(normal), renderer.render({**normal, "step": "S1", "ta": ["TA0002"], "reason": "private"}))

    def test_same_second_causal_order_and_seven_digit_xml(self):
        env = native.NativeEnvironment(1, 1234)
        parent = process()
        module = {"kind": "module", "host": "ws", "t": 1.2, "pid": 7000,
                  "image": parent["image"], "path": r"C:\Windows\System32\kernel32.dll", "ta": []}
        renderer = core.Renderer(env, [parent, module])
        start = next(row for row in renderer.render(parent) if row[0].endswith("sysmon.xml"))
        load = next(row for row in renderer.render(module) if row[0].endswith("sysmon.xml"))
        self.assertLess(start[1], load[1])
        self.assertRegex(start[2], r'SystemTime="[^".]+\.\d{7}Z"')

    def test_hash_tokens_keep_equality_and_have_no_repeated_byte_marker(self):
        env = native.NativeEnvironment(1, 1234)
        events = env.spec([{**process(1), "sha256": "11" * 32},
                           {**process(2), "sha256": "11" * 32},
                           {**process(3), "sha256": "47" * 32}])
        self.assertEqual(events[0]["sha256"], events[1]["sha256"])
        self.assertNotEqual(events[0]["sha256"], events[2]["sha256"])
        self.assertGreater(len(set(events[0]["sha256"])), 8)

    def test_file_read_is_not_a_sysmon_file_create(self):
        renderer = core.Renderer(native.NativeEnvironment(1, 1234), [])
        rows = renderer.render({"kind": "file", "host": "ws", "t": 1, "pid": 7000,
                                "image": r"C:\Windows\System32\cmd.exe", "path": r"C:\Data\private.txt",
                                "action": "READ", "ta": []})
        self.assertEqual([Path(row[0]).name for row in rows], ["ecar.json"])

    def test_tls13_has_no_passively_visible_certificate_or_http(self):
        renderer = core.Renderer(native.NativeEnvironment(1, 1234), [])
        rows = renderer.render({"kind": "network", "host": "linux", "t": 1, "pid": 7000,
                                "image": "/usr/bin/curl", "dst": "203.0.113.20", "port": 443,
                                "tls_version": "TLSv13", "sni": "portal.example", "uri": "/reports", "ta": []})
        names = {Path(row[0]).name for row in rows}
        self.assertIn("ssl.json", names)
        self.assertFalse({"http.json", "x509.json", "files.json"} & names)
        ssl = json.loads(next(row[2] for row in rows if row[0].endswith("ssl.json")))
        self.assertNotIn("cert_chain_fuids", ssl)

    def test_security_missing_commandline_policy_is_uniform(self):
        normal = process()
        renderer = core.Renderer(native.NativeEnvironment(3, 1234), [normal])
        for event in (normal, {**normal, "step": "S1", "ta": ["TA0002"]}):
            row = next(row for row in renderer.render(event) if row[0].endswith("security.xml"))
            self.assertEqual(fields(row[2])["CommandLine"], "")

    def test_task_definition_has_namespace_boundary_and_principal(self):
        renderer = core.Renderer(native.NativeEnvironment(1, 1234), [])
        event = {"kind": "win_event", "host": "ws", "t": 600, "event_id": 4698, "ta": [],
                 "data": {"SubjectUserName": "operator", "TaskName": "Refresh", "TaskContent":
                 "<Task><Triggers><CalendarTrigger><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers><Actions><Exec><Command>worker.exe</Command></Exec></Actions></Task>"}}
        row = renderer.render(event)[0]
        task = ET.fromstring(fields(row[2])["TaskContent"])
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertIsNotNone(task.find("t:Triggers/t:CalendarTrigger/t:StartBoundary", ns))
        self.assertIsNotNone(task.find("t:Principals/t:Principal/t:UserId", ns))


class NativeWorkloadTests(unittest.TestCase):
    def test_seven_sources_and_disjoint_workload_templates_without_a(self):
        first, m1 = background.build_background(native.NativeEnvironment(1, 123), 1, 123, 200)
        second, m2 = background.build_background(native.NativeEnvironment(9, 123), 9, 123, 200)
        required = {"eCAR", "Sysmon", "Security", "Zeek", "syslog", "Web", "bash"}
        self.assertEqual(set(m1["source_family_counts"]), required)
        self.assertEqual(set(m2["source_family_counts"]), required)
        self.assertFalse(set(m1["workload_template_ids"]) & set(m2["workload_template_ids"]))
        self.assertFalse(m1["reads_official_data"])
        self.assertGreaterEqual(sum(map(len, first.values())), 200)
        self.assertGreaterEqual(sum(map(len, second.values())), 200)

    def test_seed_reproduction_and_independent_validator_with_declared_skew(self):
        recipe = {"key": "fixture", "title": "native fixture", "focus": [], "notes": [],
                  "steps": {"S1": "observe execution"},
                  "events": [{**process(), "step": "S1", "ta": ["TA0002"]}]}
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            r1 = native.build_scene(Path(one), "S04", 4, 321, recipe, 200)
            native.build_scene(Path(two), "S04", 4, 321, recipe, 200)
            for path in (Path(one) / "scenes" / "S04").rglob("*"):
                if path.is_file():
                    self.assertEqual(path.read_bytes(), (Path(two) / path.relative_to(one)).read_bytes())
            (Path(one) / "manifest.json").write_text(json.dumps({"scenes": [r1]}), encoding="utf-8")
            result = validator.validate_dataset(one)
            self.assertTrue(result["ok"], result["errors"])


if __name__ == "__main__":
    unittest.main()
