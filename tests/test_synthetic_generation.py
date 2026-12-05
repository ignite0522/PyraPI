"""Focused regression tests for the offline synthetic telemetry generator."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "generate_synthetic_subject", ROOT / "scripts" / "generate_synthetic.py"
)
generate_synthetic = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(generate_synthetic)


class FakeBase:
    """Small BaseScene substitute; tests never read the A榜 corpus."""

    def __init__(self):
        self.root = Path("fake-source")
        self.records = defaultdict(list)
        self.host_ips = {}
        self.source_count = 0
        self.excluded = 0
        self.primary_times = [1_700_000_000.0]
        self.minimum = self.primary_times[0]
        self.maximum = self.primary_times[0]
        self.label_hash = "source-label"
        self.index_hash = "source-index"


def make_environment():
    return generate_synthetic.Environment(1, 12345, FakeBase())


def row_json(rows, filename):
    return [json.loads(raw) for fp, _ts, raw in rows if Path(fp).name == filename]


class EffectiveContextTests(unittest.TestCase):
    def test_child_keeps_parent_session_when_same_user_logs_in_again(self):
        specs = [
            {
                "kind": "login",
                "host": "ws",
                "t": 10,
                "user": "alice",
                "src": "10.0.0.10",
                "logon_id": "0xAAA",
                "logon_type": 10,
                "ta": [],
            },
            {
                "kind": "process",
                "host": "ws",
                "t": 11,
                "pid": 400,
                "ppid": 1,
                "image": r"C:\Windows\System32\cmd.exe",
                "parent": r"C:\Windows\explorer.exe",
                "cmd": "cmd.exe /c whoami",
                "user": "alice",
                "logon_id": "0xAAA",
                "instance": "interactive-parent",
                "ta": [],
            },
            {
                "kind": "login",
                "host": "ws",
                "t": 12,
                "user": "alice",
                "src": "198.51.100.20",
                "logon_id": "0xBBB",
                "logon_type": 10,
                "ta": [],
            },
            {
                "kind": "process",
                "host": "ws",
                "t": 13,
                "pid": 401,
                "ppid": 400,
                "image": r"C:\Windows\System32\whoami.exe",
                "parent": r"C:\Windows\System32\cmd.exe",
                "cmd": "whoami.exe /all",
                "user": "alice",
                "instance": "normal-child",
                "ta": [],
            },
        ]
        renderer = generate_synthetic.Renderer(make_environment(), specs)
        child = renderer.effective(specs[-1])
        self.assertEqual(child["logon_id"], "0xAAA")
        self.assertNotEqual(child["logon_id"], "0xBBB")

    def test_pid_reuse_has_distinct_identity_and_event_context(self):
        first = {
            "kind": "process",
            "host": "ws",
            "t": 10,
            "pid": 500,
            "ppid": 1,
            "image": r"C:\Users\alice\first.exe",
            "parent": r"C:\Windows\explorer.exe",
            "cmd": "first.exe",
            "user": "alice",
            "logon_id": "0xA",
            "instance": "first",
            "ta": [],
        }
        second = {
            **first,
            "t": 30,
            "image": r"C:\Users\bob\second.exe",
            "cmd": "second.exe",
            "user": "bob",
            "logon_id": "0xB",
            "instance": "second",
        }
        first_child = {
            "kind": "network",
            "host": "ws",
            "t": 12,
            "pid": 500,
            "image": first["image"],
            "dst": "198.51.100.50",
            "port": 443,
            "instance": "first",
            "ta": [],
        }
        second_child = {
            **first_child,
            "t": 32,
            "image": second["image"],
            "dst": "198.51.100.51",
            "instance": "second",
        }
        renderer = generate_synthetic.Renderer(make_environment(), [first, second])
        self.assertNotEqual(renderer.identity(first), renderer.identity(second))
        self.assertEqual(renderer.effective(first_child)["user"], "alice")
        self.assertEqual(renderer.effective(second_child)["user"], "bob")
        self.assertEqual(renderer.effective(first_child)["logon_id"], "0xA")
        self.assertEqual(renderer.effective(second_child)["logon_id"], "0xB")


class NetworkAndTimeTests(unittest.TestCase):
    def test_module_uses_original_ecar_file_path_field(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        path = r'C:\ProgramData\Vendor\plugin.dll'
        rows = renderer.render({
            'kind': 'module', 'host': 'ws', 't': 1, 'pid': 700,
            'image': r'C:\Tools\viewer.exe', 'path': path, 'ta': [],
        })
        ecar = row_json(rows, 'ecar.json')[0]
        self.assertEqual(ecar['properties']['file_path'], path)
        self.assertNotIn('module_path', ecar['properties'])

    def test_ip_mapping_preserves_software_versions_but_rewrites_network_addresses(self):
        env = make_environment()
        raw = (
            '<Data Name="FileVersion">1.0.0.0</Data> '
            'Chrome/121.0.0.0 Platform\\23.1.0.0\\tool.exe '
            'version=1.2.3.4 v1.2.3.5 '
            'http://8.8.8.8/api //8.8.8.8/share \\\\8.8.8.8\\share '
            '<Data Name="DestinationIp">8.8.8.8</Data>'
        )
        mapped = env.text(raw)
        for preserved in (
            '<Data Name="FileVersion">1.0.0.0</Data>',
            'Chrome/121.0.0.0', 'Platform\\23.1.0.0\\tool.exe',
            'version=1.2.3.4', 'v1.2.3.5',
        ):
            self.assertIn(preserved, mapped)
        self.assertNotIn('8.8.8.8', mapped)
        self.assertEqual(mapped.count(env.ip('8.8.8.8')), 4)
        obj = json.loads(env.text(json.dumps({
            'user_agent': 'Chrome/121.0.0.0', 'version': '1.0.0.0',
            'dst_ip': '8.8.8.8', 'certificate.subject': 'CN=8.8.8.8',
        })))
        self.assertEqual(obj['version'], '1.0.0.0')
        self.assertEqual(obj['user_agent'], 'Chrome/121.0.0.0')
        self.assertEqual(obj['dst_ip'], env.ip('8.8.8.8'))
        self.assertEqual(obj['certificate.subject'], 'CN=' + env.ip('8.8.8.8'))

    def test_process_open_distinguishes_source_and_target_identity(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        rows = renderer.render({
            'kind': 'access', 'host': 'ws', 't': 1, 'pid': 700,
            'image': r'C:\Tools\audit.exe', 'target_pid': 600,
            'target_image': r'C:\Windows\System32\lsass.exe',
            'mask': '0x1010', 'ta': [],
        })
        ecar = row_json(rows, 'ecar.json')[0]
        sysmon = ET.fromstring(next(raw for fp, _ts, raw in rows if fp.endswith('sysmon.xml')))
        fields = {node.attrib['Name']: node.text for node in sysmon.iter() if node.tag.endswith('}Data')}
        self.assertNotEqual(ecar['actorID'], ecar['objectID'])
        self.assertEqual(ecar['actorID'], fields['SourceProcessGUID'].strip('{}'))
        self.assertEqual(ecar['objectID'], fields['TargetProcessGUID'].strip('{}'))
        self.assertEqual(ecar['properties']['target_process_uuid'], ecar['objectID'])

    def test_linux_login_respects_explicit_ecar_only_source(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        event = {
            "kind": "login",
            "host": "linux",
            "t": 20,
            "pid": 4420,
            "user": "ops.release",
            "src": "198.51.100.20",
            "logon_id": "ssh-source-boundary",
            "ta": [],
        }
        explicit_rows = renderer.render({**event, "sources": ["ecar"]})
        self.assertEqual([Path(fp).name for fp, _ts, _raw in explicit_rows], ["ecar.json"])
        session = row_json(explicit_rows, "ecar.json")[0]
        self.assertEqual((session["object"], session["action"]), ("USER_SESSION", "LOGIN"))
        self.assertEqual(session["properties"]["logon_id"], event["logon_id"])
        # Absence of an override still represents the usual paired sources.
        default_rows = renderer.render(event)
        self.assertEqual(
            {Path(fp).name for fp, _ts, _raw in default_rows},
            {"ecar.json", "syslog.log"},
        )

    def test_literal_https_target_has_ip_certificate_and_no_invented_sni(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        destination = "203.0.113.41"
        rows = renderer.render(
            {
                "kind": "network",
                "host": "linux",
                "t": 40,
                "pid": 4450,
                "image": "/usr/bin/curl",
                "dst": destination,
                "port": 443,
                "uri": "/upload",
                "method": "PUT",
                "ta": [],
            }
        )
        ssl = row_json(rows, "ssl.json")[0]
        certificate = row_json(rows, "x509.json")[0]
        self.assertNotIn("server_name", ssl)
        self.assertEqual(certificate["certificate.subject"], f"CN={destination}")
        self.assertEqual(certificate["san.ip"], [destination])
        self.assertNotIn("san.dns", certificate)
        self.assertEqual(ssl["cert_chain_fuids"], [certificate["id"]])
        self.assertFalse(row_json(rows, "http.json"))

    def test_dns_txt_and_srv_preserve_query_types_and_non_address_answers(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        cases = (
            ("TXT", 16, "_dmarc.mail.example", ["v=DMARC1; p=quarantine"]),
            ("SRV", 33, "_kerberos._tcp.example", ["0 100 88 dc.example"]),
        )
        for name, number, query, answers in cases:
            with self.subTest(qtype=name):
                rows = renderer.render(
                    {
                        "kind": "dns",
                        "host": "db",
                        "t": 50,
                        "pid": 4460,
                        "image": "/usr/bin/dig",
                        "query": query,
                        "qtype": name,
                        "answers": answers,
                        "sources": ["zeek"],
                        "ta": [],
                    }
                )
                self.assertEqual([Path(fp).name for fp, _ts, _raw in rows], ["dns.json"])
                dns = row_json(rows, "dns.json")[0]
                self.assertEqual((dns["qtype_name"], dns["qtype"]), (name, number))
                self.assertEqual(dns["query"], query)
                self.assertEqual(dns["answers"], answers)
                self.assertEqual(len(dns["TTLs"]), len(answers))

    def test_tls_defaults_for_443_and_8443_and_keeps_zeek_references_consistent(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        for port in (443, 8443):
            with self.subTest(port=port):
                rows = renderer.render(
                    {
                        "kind": "network",
                        "host": "ws",
                        "t": port,
                        "pid": 77,
                        "image": r"C:\Tools\sync.exe",
                        "dst": "198.51.100.77",
                        "port": port,
                        "uri": "/upload",
                        "method": "POST",
                        "body_bytes": 4096,
                        "ta": [],
                    }
                )
                names = [Path(fp).name for fp, _ts, _raw in rows]
                self.assertIn("conn.json", names)
                self.assertIn("ssl.json", names)
                self.assertIn("x509.json", names)
                self.assertIn("files.json", names)
                self.assertNotIn("http.json", names)
                conn = row_json(rows, "conn.json")[0]
                ssl = row_json(rows, "ssl.json")[0]
                cert = row_json(rows, "x509.json")[0]
                cert_file = [
                    row
                    for row in row_json(rows, "files.json")
                    if row.get("source") == "SSL"
                ][0]
                self.assertEqual(ssl["uid"], conn["uid"])
                self.assertEqual(ssl["cert_chain_fuids"], [cert["id"]])
                self.assertEqual(cert_file["fuid"], cert["id"])
                self.assertEqual(cert_file["conn_uids"], [conn["uid"]])

    def test_background_time_fields_shift_but_duration_does_not(self):
        env = make_environment()
        original = {
            "ts": 1_710_000_000.5,
            "duration": 12.75,
            "certificate.not_valid_before": 1_709_000_000,
            "certificate.not_valid_after": 1_719_000_000,
            "compile_ts": 1_708_000_000,
        }
        shifted = json.loads(
            env.raw(
                "data/SENSOR-NET-01/conn.json",
                json.dumps(original, separators=(",", ":")),
            )
        )
        for key in (
            "ts",
            "certificate.not_valid_before",
            "certificate.not_valid_after",
            "compile_ts",
        ):
            self.assertEqual(shifted[key], original[key] + env.delta)
        self.assertEqual(shifted["duration"], original["duration"])


class ReproducibilityTests(unittest.TestCase):
    @staticmethod
    def _fixture_recipe():
        return {
            "key": "repro-fixture",
            "title": "reproducibility fixture",
            "focus": [],
            "steps": {"S1": "one process event"},
            "events": [
                {
                    "kind": "process",
                    "host": "ws",
                    "t": 12,
                    "step": "S1",
                    "ta": ["TA0002"],
                    "pid": 700,
                    "ppid": 1,
                    "image": r"C:\Windows\System32\cmd.exe",
                    "parent": r"C:\Windows\explorer.exe",
                    "cmd": "cmd.exe /c whoami",
                    "user": "alice",
                }
            ],
            "notes": ["fixture metadata"],
        }

    @staticmethod
    def _tree_bytes(root, relative):
        base = Path(root) / relative
        return {
            path.relative_to(base).as_posix(): path.read_bytes()
            for path in sorted(base.rglob("*"))
            if path.is_file()
        }

    def test_build_scene_is_byte_reproducible_for_same_seed(self):
        recipe = self._fixture_recipe()
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second, tempfile.TemporaryDirectory() as changed:
            generate_synthetic.build_scene(
                Path(first), "S01", 1, 20261205, recipe, FakeBase()
            )
            generate_synthetic.build_scene(
                Path(second), "S01", 1, 20261205, recipe, FakeBase()
            )
            generate_synthetic.build_scene(
                Path(changed), "S01", 1, 20261206, recipe, FakeBase()
            )

            for relative in ("scenes/S01", "metadata/S01.json", "blind/S01"):
                with self.subTest(relative=relative):
                    self.assertEqual(
                        self._tree_bytes(first, relative),
                        self._tree_bytes(second, relative),
                    )

            same_scene = self._tree_bytes(first, "scenes/S01")
            changed_scene = self._tree_bytes(changed, "scenes/S01")
            self.assertNotEqual(same_scene, changed_scene)


class OutputSafetyTests(unittest.TestCase):
    def test_zero_label_metadata_does_not_leak_into_raw_or_record_ids(self):
        recipe = {
            "key": "metadata-is-private",
            "title": "metadata",
            "focus": [],
            "steps": {"S1": "one normal event"},
            "events": [
                {
                    "kind": "process",
                    "host": "ws",
                    "t": 1,
                    "step": "S1",
                    "ta": [],
                    "pid": 700,
                    "ppid": 1,
                    "image": r"C:\Windows\System32\cmd.exe",
                    "parent": r"C:\Windows\explorer.exe",
                    "cmd": "cmd.exe /c whoami",
                    "user": "alice",
                    "reason": "private explanation",
                }
            ],
            "notes": [],
        }
        # The event has a step for this fixture so it is retained in the label,
        # while the reason remains metadata-only and is never rendered.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = generate_synthetic.build_scene(
                root, "S01", 1, 12345, recipe, FakeBase()
            )
            self.assertEqual(result["attack_records"], 3)
            scene = root / "scenes" / "S01"
            index = json.loads((scene / "Label_Index.json").read_text())
            self.assertTrue(index)
            for rid in index:
                self.assertNotIn("reason", rid.lower())
                self.assertNotIn("step", rid.lower())
            for path in (scene / "data").rglob("*"):
                if path.is_file():
                    text = path.read_text(encoding="utf-8")
                    self.assertNotIn("private explanation", text)
                    self.assertNotIn('"reason"', text)
                    self.assertNotIn('"step"', text)

    def test_xml_escapes_special_text_and_uses_event_versions(self):
        renderer = generate_synthetic.Renderer(make_environment(), [])
        event = {"kind": "win_event", "host": "ws", "t": 1, "ta": []}
        _fp, _ts, security = renderer.xml(
            event,
            4698,
            {"TaskName": "A&B<task>", "TaskContent": "\"quoted\""},
            channel="security",
        )
        ET.fromstring(security)
        self.assertIn("<Version>1</Version>", security)
        self.assertIn("A&amp;B&lt;task&gt;", security)
        # Quotes are valid in XML text nodes; ampersand and angle brackets must
        # be escaped, while the text value remains recoverable.
        self.assertIn(">\"quoted\"</Data>", security)
        _fp, _ts, sysmon = renderer.xml(
            event,
            1,
            {"Image": r"C:\Tools\a&b.exe"},
            channel="sysmon",
        )
        ET.fromstring(sysmon)
        self.assertIn("<Version>5</Version>", sysmon)
        self.assertIn(r"C:\Tools\a&amp;b.exe", sysmon)


if __name__ == "__main__":
    unittest.main()
