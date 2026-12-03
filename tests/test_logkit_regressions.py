"""Synthetic logkit checks with no competition data or model dependencies."""

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock
from xml.sax.saxutils import escape


WORKSPACE = Path(__file__).resolve().parents[1] / "submission_agent" / "workspace"
SPEC = importlib.util.spec_from_file_location(
    "logkit_regression_subject", WORKSPACE / "logkit.py"
)
logkit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(logkit)


def xml_event(event_id, values, timestamp="2024-01-01T00:00:00.000000Z"):
    data = "".join(
        f'<Data Name="{key}">{escape(str(value))}</Data>'
        for key, value in values.items()
    )
    return (
        "<Event><System>"
        f"<EventID>{event_id}</EventID>"
        f'<TimeCreated SystemTime="{timestamp}"/>'
        "<Computer>HOST-01.example.test</Computer>"
        f"</System><EventData>{data}</EventData></Event>"
    )


class TimestampTests(unittest.TestCase):
    def test_utc_microseconds(self):
        self.assertAlmostEqual(
            logkit._iso("2024-01-01T00:00:00.123456Z"),
            1704067200.123456,
            places=5,
        )

    def test_utc_seven_digit_fraction(self):
        self.assertAlmostEqual(
            logkit._iso("2024-01-01T00:00:00.1234567Z"),
            1704067200.123456,
            places=5,
        )

    def test_numeric_timezone_without_fraction(self):
        self.assertEqual(
            logkit._iso("2024-01-01T08:00:00+08:00"), 1704067200.0
        )

    def test_invalid_timestamp_is_tolerated(self):
        self.assertIsNone(logkit._iso("not-a-timestamp"))

    def test_utc_without_fraction(self):
        self.assertEqual(logkit._iso("2024-01-01T00:00:00Z"), 1704067200.0)

    def test_utc_milliseconds(self):
        self.assertEqual(
            logkit._iso("2024-01-01T00:00:00.123Z"), 1704067200.123
        )

    def test_zero_millisecond_fraction(self):
        self.assertEqual(
            logkit._iso("2024-01-01T00:00:00.000Z"), 1704067200.0
        )

    def test_syslog_whole_seconds_keeps_normalized_timestamp(self):
        raw = (
            "<30>1 2024-01-01T00:00:00Z HOST-01 service 42 - - "
            "session opened for user example"
        )
        fields = logkit.fields("data/HOST-01.example.test/syslog.log", raw)
        self.assertEqual(fields["src"], "syslog")
        self.assertIn("ts", fields)
        self.assertEqual(fields["ts"], 1704067200.0)

    def test_fractional_timestamp_keeps_positive_and_negative_offsets(self):
        for timestamp in (
            "2024-01-01T08:00:00.123456+08:00",
            "2023-12-31T18:30:00.123456-05:30",
            "2024-01-01T08:00:00.1234567+0800",
        ):
            with self.subTest(timestamp=timestamp):
                self.assertAlmostEqual(
                    logkit._iso(timestamp), 1704067200.123456, places=5
                )

    def test_naive_timestamp_uses_utc(self):
        self.assertEqual(
            logkit._iso("2024-01-01T00:00:00.123"), 1704067200.123
        )

    @unittest.skipUnless(hasattr(time, "tzset"), "requires tzset")
    def test_naive_timestamp_is_independent_of_local_timezone(self):
        try:
            with mock.patch.dict(os.environ, {"TZ": "UTC-08"}):
                time.tzset()
                self.assertEqual(
                    logkit._iso("2024-01-01T00:00:00"), 1704067200.0
                )
        finally:
            time.tzset()

    def test_whitespace_and_lowercase_utc_suffix(self):
        self.assertEqual(
            logkit._iso(" 2024-01-01T00:00:00z "), 1704067200.0
        )

    def test_invalid_and_nonfinite_iso_values_are_tolerated(self):
        for timestamp in (
            None, 17, [], {}, float("nan"), float("inf"), float("-inf"),
            "", "NaN", "Infinity", "2024-01-01T00:00:00+99:00",
        ):
            with self.subTest(timestamp=timestamp):
                self.assertIsNone(logkit._iso(timestamp))

    def test_nonfinite_numeric_timestamps_are_not_normalized(self):
        for timestamp in (
            float("nan"), float("inf"), float("-inf"), "nan", "inf",
            "1e5000", True, "invalid",
        ):
            with self.subTest(timestamp=timestamp):
                fields = logkit.fields(
                    "data/SENSOR-01/conn.json",
                    json.dumps({"ts": timestamp, "uid": "connection-example"}),
                )
                self.assertNotIn("ts", fields)
                self.assertEqual(fields["uid"], "connection-example")
                fields = logkit.fields(
                    "data/HOST-01/ecar.json",
                    json.dumps({
                        "timestamp_ms": timestamp, "object": "PROCESS",
                        "action": "CREATE", "properties": {"pid": 256},
                    }),
                )
                self.assertNotIn("ts", fields)
                self.assertEqual(fields["pid"], 256)

    def test_epoch_zero_is_a_valid_ecar_timestamp(self):
        fields = logkit.fields(
            "data/HOST-01/ecar.json",
            json.dumps({
                "timestamp_ms": 0, "object": "PROCESS", "action": "CREATE",
            }),
        )
        self.assertEqual(fields["ts"], 0.0)

    def test_nonfinite_bash_timestamp_is_not_normalized(self):
        fields = logkit.fields(
            "data/HOST-01/bash_history/example.bash_history", "#inf\ntrue"
        )
        self.assertNotIn("ts", fields)
        self.assertEqual(fields["cmd"], "true")


class NormalizedFieldTests(unittest.TestCase):
    def test_security_4688_creator_is_parent_not_child(self):
        raw = xml_event(
            4688,
            {
                "NewProcessId": "0x100",
                "ProcessId": "0x80",
                "NewProcessName": r"C:\Tools\child.exe",
                "ParentProcessName": r"C:\Tools\parent.exe",
                "SubjectUserName": "example",
            },
        )
        fields = logkit.fields(
            "data/HOST-01.example.test/windows_event_security.xml", raw
        )
        self.assertEqual(fields["pid"], 256)
        self.assertEqual(fields["ppid"], 128)
        self.assertEqual(fields["image"], r"C:\Tools\child.exe")
        self.assertEqual(fields["parent"], r"C:\Tools\parent.exe")

    def test_ecar_process_fields_and_raw_extensions_are_preserved(self):
        raw = json.dumps(
            {
                "timestamp_ms": 1704067200123,
                "object": "PROCESS",
                "action": "CREATE",
                "pid": 256,
                "ppid": 128,
                "principal": "example",
                "properties": {
                    "image_path": "/usr/local/bin/example",
                    "command_line": "/usr/local/bin/example --check",
                    "parent_image_path": "/bin/sh",
                    "custom_detail": "retained",
                },
            }
        )
        fields = logkit.fields("data/HOST-01.example.test/ecar.json", raw)
        self.assertEqual(fields["ts"], 1704067200.123)
        self.assertEqual(fields["pid"], 256)
        self.assertEqual(fields["ppid"], 128)
        self.assertEqual(fields["cmd"], "/usr/local/bin/example --check")
        self.assertEqual(fields["_"]["custom_detail"], "retained")

    def test_ecar_session_type_remains_supported(self):
        raw = json.dumps(
            {
                "object": "USER_SESSION",
                "action": "LOGIN",
                "properties": {"session_type": "local"},
            }
        )
        fields = logkit.fields("data/HOST-01.example.test/ecar.json", raw)
        self.assertEqual(fields["logon_type"], "local")

    def test_ecar_logon_type_fallback_is_normalized(self):
        raw = json.dumps(
            {
                "object": "USER_SESSION",
                "action": "LOGIN",
                "properties": {"logon_type": "3"},
            }
        )
        fields = logkit.fields("data/HOST-01.example.test/ecar.json", raw)
        self.assertEqual(fields["_"]["logon_type"], "3")
        self.assertIn("logon_type", fields)
        self.assertEqual(str(fields["logon_type"]), "3")

    def test_ecar_session_type_precedence_and_empty_fallback(self):
        for session_type, expected in (("local", "local"), ("", "3"), ("-", "3")):
            with self.subTest(session_type=session_type):
                fields = logkit.fields(
                    "data/HOST-01/ecar.json",
                    json.dumps({
                        "object": "USER_SESSION", "action": "LOGIN",
                        "properties": {
                            "session_type": session_type, "logon_type": "3",
                        },
                    }),
                )
                self.assertEqual(fields["logon_type"], expected)

    def assert_source_process_is_normalized(self, event_id):
        raw = xml_event(
            event_id,
            {
                "SourceProcessId": "256",
                "TargetProcessId": "512",
                "SourceImage": r"C:\Tools\source.exe",
                "TargetImage": r"C:\Tools\target.exe",
            },
        )
        fields = logkit.fields(
            "data/HOST-01.example.test/windows_event_sysmon.xml", raw
        )
        self.assertEqual(fields["target_pid"], 512)
        self.assertEqual(fields["image"], r"C:\Tools\source.exe")
        self.assertIn("pid", fields)
        self.assertEqual(fields["pid"], 256)

    def test_sysmon_8_source_process_id_is_normalized(self):
        self.assert_source_process_is_normalized(8)

    def test_sysmon_10_source_process_id_is_normalized(self):
        self.assert_source_process_is_normalized(10)

    def test_sysmon_source_process_id_takes_precedence_in_source_events(self):
        for event_id in (8, 10):
            with self.subTest(event_id=event_id):
                fields = logkit.fields(
                    "data/HOST-01/windows_event_sysmon.xml",
                    xml_event(event_id, {
                        "SourceProcessId": "0x100", "ProcessId": "128",
                        "TargetProcessId": "512",
                    }),
                )
                self.assertEqual(fields["pid"], 256)
                self.assertEqual(fields["target_pid"], 512)

    def test_nonfinite_pid_does_not_discard_other_ecar_fields(self):
        fields = logkit.fields(
            "data/HOST-01/ecar.json",
            json.dumps({
                "object": "PROCESS", "action": "CREATE",
                "properties": {"pid": float("inf"), "image_path": "/bin/example"},
            }),
        )
        self.assertNotIn("pid", fields)
        self.assertEqual(fields["image"], "/bin/example")

    def test_xml_entities_are_decoded_only_in_normalized_fields(self):
        image = r"C:\Research & Tools\<worker>.exe"
        fields = logkit.fields(
            "data/HOST-01/windows_event_sysmon.xml",
            xml_event(1, {"ProcessId": "256", "Image": image}),
        )
        self.assertEqual(fields["image"], image)
        self.assertEqual(fields["_"]["Image"], escape(image))

    def test_numeric_xml_entities_are_decoded_in_paths(self):
        raw = xml_event(1, {"Image": "C:__SEP__Tools__SEP__worker.exe"})
        raw = raw.replace("__SEP__", "&#92;")
        fields = logkit.fields("data/HOST-01/windows_event_sysmon.xml", raw)
        self.assertEqual(fields["image"], r"C:\Tools\worker.exe")
        self.assertEqual(fields["_"]["Image"], "C:&#92;Tools&#92;worker.exe")

    def test_sysmon_process_and_parent_guids_preserve_original_identity(self):
        values = {
            "ProcessGuid": "{Child-Identity}", "ParentProcessGuid": "{Parent-Identity}",
            "ProcessId": "256", "ParentProcessId": "128",
        }
        fields = logkit.fields(
            "data/HOST-01/windows_event_sysmon.xml", xml_event(1, values)
        )
        self.assertEqual(fields["process_guid"], values["ProcessGuid"])
        self.assertEqual(fields["parent_process_guid"], values["ParentProcessGuid"])
        self.assertEqual(fields["_"]["ProcessGuid"], values["ProcessGuid"])

    def test_sysmon_source_and_target_guid_spelling_variants(self):
        for event_id in (8, 10):
            for suffix in ("Guid", "GUID"):
                with self.subTest(event_id=event_id, suffix=suffix):
                    source = "SourceProcess" + suffix
                    target = "TargetProcess" + suffix
                    fields = logkit.fields(
                        "data/HOST-01/windows_event_sysmon.xml",
                        xml_event(event_id, {
                            source: "{Source-Identity}", target: "{Target-Identity}",
                            "SourceProcessId": "256", "TargetProcessId": "512",
                        }),
                    )
                    self.assertEqual(fields["process_guid"], "{Source-Identity}")
                    self.assertEqual(fields["target_process_guid"], "{Target-Identity}")
                    self.assertEqual(fields["_"][source], "{Source-Identity}")

    def test_ecar_object_ids_are_not_assumed_to_be_process_ids(self):
        for object_type in ("PROCESS", "FILE", "USER_SESSION"):
            with self.subTest(object_type=object_type):
                fields = logkit.fields(
                    "data/HOST-01/ecar.json",
                    json.dumps({
                        "object": object_type, "action": "CREATE",
                        "objectID": "Object-Identity", "actorID": "Actor-Identity",
                    }),
                )
                self.assertEqual(fields["object_id"], "Object-Identity")
                self.assertEqual(fields["actor_id"], "Actor-Identity")
                self.assertEqual(fields["_"]["objectID"], "Object-Identity")
                self.assertNotIn("process_guid", fields)
                self.assertNotIn("pid", fields)

    def test_zeek_association_identifiers_remain_available_in_raw_fields(self):
        raw = json.dumps(
            {
                "ts": 1704067200.0,
                "uid": "connection-example",
                "id.orig_h": "192.0.2.10",
                "id.resp_h": "198.51.100.20",
                "cert_chain_fuids": ["file-example"],
            }
        )
        fields = logkit.fields("data/SENSOR-01/ssl.json", raw)
        self.assertEqual(fields["_"]["uid"], "connection-example")
        self.assertEqual(fields["_"]["cert_chain_fuids"], ["file-example"])
        self.assertEqual(fields["src_ip"], "192.0.2.10")
        self.assertEqual(fields["dst_ip"], "198.51.100.20")

    def test_zeek_association_identifiers_are_normalized_without_coercion(self):
        associations = {
            "uid": "Connection-Example", "fuid": "File-Example",
            "conn_uids": ["Connection-Example", "Connection-Other"],
            "cert_chain_fuids": ["Certificate-Example"],
            "client_cert_chain_fuids": ["Client-Certificate-Example"],
            "orig_fuids": ["Upload-Example"], "resp_fuids": ["Download-Example"],
            "parent_fuid": "Parent-File-Example",
        }
        fields = logkit.fields("data/SENSOR-01/ssl.json", json.dumps(associations))
        for key, value in associations.items():
            with self.subTest(key=key):
                self.assertEqual(fields[key], value)
                self.assertEqual(fields["_"][key], value)
                self.assertIn(key, logkit.NORM_KEYS)
                self.assertIn(key, logkit.CONSUMED)

    def test_new_identity_and_fallback_fields_are_registered_for_schema(self):
        self.assertTrue({
            "process_guid", "parent_process_guid", "target_process_guid",
            "object_id", "actor_id",
        }.issubset(logkit.NORM_KEYS))
        self.assertTrue({
            "ProcessGuid", "SourceProcessGuid", "SourceProcessGUID",
            "ParentProcessGuid", "TargetProcessGuid", "TargetProcessGUID",
            "SourceProcessId", "SourceProcessID", "TargetProcessId", "ProcessID",
            "objectID", "actorID", "logon_type",
        }.issubset(logkit.CONSUMED))

    def test_x509_id_is_a_file_identifier_only_in_x509_logs(self):
        for filename in ("x509.json", "conn.json", "ecar.json"):
            with self.subTest(filename=filename):
                fields = logkit.fields(
                    f"data/SENSOR-01/{filename}",
                    json.dumps({"id": "Certificate-File-Example"}),
                )
                self.assertEqual(fields["_"]["id"], "Certificate-File-Example")
                if filename == "x509.json":
                    self.assertEqual(fields["fuid"], "Certificate-File-Example")
                else:
                    self.assertNotIn("fuid", fields)
        fields = logkit.fields(
            "data/SENSOR-01/x509.json",
            json.dumps({"id": "Legacy-File-Example", "fuid": "File-Example"}),
        )
        self.assertEqual(fields["fuid"], "File-Example")
        self.assertIn("id", logkit.CONSUMED)


class IndexedRecordTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pyrapi-logkit-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.scene = "synthetic-scene"
        self.scene_root = self.root / self.scene
        self.scene_root.mkdir()
        patcher = mock.patch.object(logkit, "SCENES_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        logkit.drop_cache()
        self.addCleanup(logkit.drop_cache)
        self.index = {}

    def add_file(self, filepath, contents, indexed_numbers):
        path = self.scene_root / filepath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        ids = []
        for number in indexed_numbers:
            rid = f"pr-synthetic-{len(self.index) + 1:04d}"
            self.index[rid] = {"filepath": filepath, "linenumber": number}
            ids.append(rid)
        (self.scene_root / "Label_Index.json").write_text(
            json.dumps(self.index), encoding="utf-8"
        )
        logkit.drop_cache()
        return ids

    def test_json_line_number_includes_unindexed_lines(self):
        first, third = self.add_file(
            "data/HOST-01/ecar.json",
            '{"value":1}\n{"value":2}\n{"value":3}\n',
            [1, 3],
        )
        records = list(logkit.iter_records(self.scene, "data/HOST-01/ecar.json"))
        self.assertEqual(
            records,
            [(first, 1, '{"value":1}'), (third, 3, '{"value":3}')],
        )

    def test_xml_number_counts_events_not_physical_lines(self):
        first = xml_event(1, {"ProcessId": "256"})
        second = xml_event(5, {"ProcessId": "256"})
        ids = self.add_file(
            "data/HOST-01/windows_event_sysmon.xml",
            "<Events>\n" + first + "\n\n" + second + "\n</Events>\n",
            [1, 2],
        )
        self.assertEqual(
            logkit.records_by_id(self.scene, ids),
            dict(zip(ids, [first, second])),
        )

    def test_bash_multiline_commands_share_one_timestamp_record(self):
        ids = self.add_file(
            "data/HOST-01/bash_history/example.bash_history",
            "#1704067200\nprintf first\nprintf second\n#1704067201\nprintf third\n",
            [1, 2],
        )
        self.assertEqual(
            logkit.records_by_id(self.scene, ids),
            {
                ids[0]: "#1704067200\nprintf first\nprintf second",
                ids[1]: "#1704067201\nprintf third",
            },
        )

    def test_original_record_lookup_does_not_truncate_long_xml(self):
        raw = xml_event(
            1,
            {"Padding": "x" * 2200, "ParentImage": r"C:\Tools\parent.exe"},
        )
        ids = self.add_file(
            "data/HOST-01/windows_event_sysmon.xml", raw + "\n", [1]
        )
        self.assertGreater(len(raw), 2000)
        self.assertEqual(logkit.record(self.scene, ids[0]), raw)


if __name__ == "__main__":
    unittest.main()
