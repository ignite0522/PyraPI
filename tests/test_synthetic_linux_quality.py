"""Story-level invariants for the independent Linux regression scenarios.

These checks target shortcuts and impossible telemetry, not Agent predictions.
"""
from __future__ import annotations

import base64
import json
import re
import unittest
from pathlib import Path


RECIPES = json.loads(
    (Path(__file__).resolve().parents[1] / "scripts" / "synthetic_linux.json")
    .read_text(encoding="utf-8")
)
BY_KEY = {recipe["key"]: recipe for recipe in RECIPES}


class LinuxStoryQualityTests(unittest.TestCase):
    def test_labels_have_observable_steps_and_authentication_is_not_initial_access(self):
        self.assertEqual(len(RECIPES), 6)
        for recipe in RECIPES:
            with self.subTest(recipe=recipe["key"]):
                self.assertEqual(
                    set(recipe["steps"]),
                    {event["step"] for event in recipe["events"] if event["step"]},
                )
                for event in recipe["events"]:
                    self.assertGreaterEqual(event["t"], 0)
                    self.assertLessEqual(event["t"], 14 * 86400)
                    if not event["step"]:
                        self.assertEqual(event["ta"], [])
                    if event["kind"] == "login":
                        self.assertNotIn("TA0001", event["ta"])

    def test_two_internal_repeated_attacks_cannot_be_found_by_new_program_or_new_file(self):
        for key in ("cron_delayed", "service_override"):
            recipe = BY_KEY[key]
            attack = [event for event in recipe["events"] if event["step"]]
            start = min(event["t"] for event in attack)
            baseline_images = {
                event["image"] for event in recipe["events"]
                if not event["step"] and event["kind"] == "process"
                and event["t"] < start
            }
            with self.subTest(recipe=key):
                self.assertGreaterEqual(len({int(event["t"] // 86400) for event in attack}), 3)
                self.assertFalse(any(
                    event["kind"] == "file" and event.get("action", "CREATE") == "CREATE"
                    for event in attack
                ))
                self.assertNotRegex(json.dumps(attack), r"@(?:EXT|DROP)@")
                self.assertTrue({event["image"] for event in attack if event["kind"] == "process"} <= baseline_images)

    def test_every_scene_has_complete_new_file_execution_and_public_upload_controls(self):
        for recipe in RECIPES:
            normal = [event for event in recipe["events"] if not event["step"]]
            with self.subTest(recipe=recipe["key"]):
                self.assertGreaterEqual(len(normal), 20)
                created_scripts = [event["path"] for event in normal
                    if event["kind"] == "file" and event.get("action", "CREATE") == "CREATE"
                    and event["path"].endswith(".py")]
                self.assertTrue(created_scripts)
                for path in created_scripts:
                    self.assertTrue(any(event["kind"] == "process" and path in event["cmd"]
                        and event["image"] == "/usr/bin/python3" for event in normal))
                self.assertTrue(any(event["kind"] == "network" and event.get("dst") == "@EXT@"
                    and event.get("body_bytes", 0) > 1_000_000 for event in normal))

    def test_observed_parent_and_process_images_agree(self):
        for recipe in RECIPES:
            processes = [event for event in recipe["events"] if event["kind"] == "process"]
            for event in recipe["events"]:
                if "pid" not in event or "image" not in event:
                    continue
                pid = event["ppid"] if event["kind"] == "process" else event["pid"]
                prior = [process for process in processes
                    if process["host"] == event["host"] and process["pid"] == pid
                    and process["t"] <= event["t"]]
                if not prior:
                    continue  # An already-running or deliberately unobserved instance.
                expected = max(prior, key=lambda process: process["t"])["image"]
                field = "parent" if event["kind"] == "process" else "image"
                with self.subTest(recipe=recipe["key"], time=event["t"], pid=event["pid"]):
                    self.assertEqual(event[field], expected)

    def test_dns_missing_telemetry_is_real_and_encoded_fragments_are_valid(self):
        attack = [event for event in BY_KEY["dns_trickle"]["events"] if event["step"]]
        self.assertFalse(any(event["kind"] in {"process", "bash"} for event in attack))
        dns = [event for event in attack if event["kind"] == "dns"]
        sequences = [int(event["query"].split(".")[0][1:]) for event in dns]
        self.assertEqual(sorted(sequences), list(range(1, len(dns) + 1)))
        for event in BY_KEY["dns_trickle"]["events"]:
            if event["kind"] != "dns":
                continue
            query = event["query"].replace("@TOKEN@", "metrics123")
            self.assertLessEqual(len(query), 253)
            for label in query.split("."):
                self.assertLessEqual(len(label), 63)
                self.assertRegex(label, r"^[A-Za-z0-9-]+$")
        for steps, marker in (({"S3", "S4"}, b"dataset=payroll-bank-accounts;"), ({"S5"}, b"dataset=bonus-adjustments;")):
            parts = sorted((event for event in dns if event["step"] in steps), key=lambda event: int(event["query"].split(".")[0][1:]))
            encoded = "".join(event["query"].split(".")[1] for event in parts)
            payload = base64.b32decode(encoded + "=" * (-len(encoded) % 8))
            self.assertTrue(payload.startswith(marker))

    def test_file_reads_only_request_sources_that_can_observe_reads(self):
        for recipe in RECIPES:
            for event in recipe["events"]:
                if event["kind"] == "file" and event.get("action") == "READ":
                    self.assertEqual(event["sources"], ["ecar"])


if __name__ == "__main__":
    unittest.main()
