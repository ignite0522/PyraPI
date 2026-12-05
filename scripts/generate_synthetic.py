#!/usr/bin/env python3
"""Build reproducible semi-synthetic competition scenes; never execute event commands.

The original training data is read only. Its labelled positives are removed before
adding independently specified attack and maintenance events. Everything written
by this program is an offline log record, not a command to run on a target.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import sys
import uuid
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr


HERE = Path(__file__).resolve().parent
EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.S)
ISO_RE = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:?\d\d)?")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# Four-component software versions are syntactically valid IPv4 addresses.
# Preserve explicit version/UA fields and product/path version components while
# continuing to rewrite real addresses in URLs, UNC paths and command lines.
PROTECTED_TEXT_RE = re.compile(
    r'<Data\b[^>]*\bName=[\"\'](?:FileVersion|ProductVersion|UserAgent)[\"\'][^>]*>.*?</Data>'
    r'|"(?:file_?version|product_?version|version|user_?agent)"\s*:\s*"(?:\\.|[^"\\])*"'
    r'|\b(?:file_?version|product_?version|version)\s*[=:]\s*[vV]?\d+(?:\.\d+){3,}'
    r'|[A-Za-z][A-Za-z0-9_. -]*[\\/]\d+(?:\.\d+){3,}',
    re.I | re.S,
)
WEB_TS_RE = re.compile(r"\[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
ROLES = {
    "ws": "WKS-FIN-014", "ws2": "WKS-ENG-021", "ws3": "WKS-HR-009",
    "fs": "FS-01", "dc": "DC-01", "web": "WEB-01", "mail": "MAIL-01",
    "linux": "APP-LNX-02", "db": "DB-01", "sensor": "SENSOR-NET-01",
}
LINUX_ROLES = {"linux", "db"}
FALLBACK_IPS = {
    "ws": "10.20.20.14", "ws2": "10.20.20.21", "ws3": "10.20.20.9",
    "fs": "10.20.40.10", "dc": "10.20.10.10", "web": "10.20.50.10",
    "mail": "10.20.30.10", "linux": "10.20.30.12", "db": "10.20.60.10",
}


def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def guid(value):
    return str(uuid.UUID(hex=digest("pyrapi-offline/" + value)[:32], version=4))


def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def windows_stamp(ts):
    # Windows FILETIME has seven fractional digits. This is a serialization
    # convention shared by ALL synthetic events, never a membership marker.
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def raw_records(path):
    if path.suffix == ".xml":
        yield from (m.group(0) for m in EVENT_RE.finditer(path.read_text(encoding="utf-8-sig")))
    elif path.name.endswith(".bash_history"):
        current = []
        with path.open(encoding="utf-8-sig") as stream:
            for line in stream:
                line = line.rstrip("\r\n")
                if re.fullmatch(r"#\d+", line):
                    if current:
                        yield "\n".join(current)
                    current = [line]
                elif current:
                    current.append(line)
        if current:
            yield "\n".join(current)
    else:
        with path.open(encoding="utf-8-sig") as stream:
            yield from (line.rstrip("\r\n") for line in stream)


def timestamp(raw):
    if raw.startswith("{"):
        match = re.search(r'"(timestamp_ms|ts)"\s*:\s*([0-9.]+)', raw)
        if match:
            return float(match[2]) / (1000 if match[1] == "timestamp_ms" else 1)
    if re.match(r"#\d+\n", raw):
        return float(raw.split("\n", 1)[0][1:])
    match = ISO_RE.search(raw)
    if match:
        return datetime.fromisoformat(match[0].replace("Z", "+00:00")).replace(
            tzinfo=timezone.utc
        ).timestamp() if not match[4] else datetime.fromisoformat(match[0].replace("Z", "+00:00")).timestamp()
    match = WEB_TS_RE.search(raw)
    if match:
        return datetime.strptime(match[1], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    return None


class BaseScene:
    def __init__(self, root):
        self.root = root
        index = json.loads((root / "Label_Index.json").read_text(encoding="utf-8-sig"))
        label = json.loads((root / "Label.json").read_text(encoding="utf-8-sig"))
        positives = set(label["physical_id_set"])
        for section in ("ta_physical_ids", "storyline_attack_steps"):
            for values in label[section].values():
                positives.update(values if isinstance(values, list) else [values])
        if positives - index.keys():
            raise ValueError(f"Invalid source labels: {root}")
        locations = {(value["filepath"], value["linenumber"]): key for key, value in index.items()}
        if len(locations) != len(index):
            raise ValueError(f"Source index has duplicate locations: {root}")
        self.records = defaultdict(list)
        self.host_ips = defaultdict(Counter)
        self.source_count = len(index)
        self.excluded = len(positives)
        self.primary_times = []
        for fp in sorted({value["filepath"] for value in index.values()}):
            for number, raw in enumerate(raw_records(root / fp), 1):
                rid = locations.get((fp, number))
                if rid is None:
                    raise ValueError(f"Unindexed source record: {fp}:{number}")
                if rid in positives:
                    continue
                ts = timestamp(raw)
                if ts is None:
                    raise ValueError(f"Source record has no parseable time: {fp}:{number}")
                self.records[fp].append((ts, raw))
                if fp.endswith("/ecar.json"):
                    self.primary_times.append(ts)
                    if '"FLOW"' in raw:
                        event = json.loads(raw)
                        props = event.get("properties", {})
                        field = "dst_ip" if props.get("direction") == "INBOUND" else "src_ip"
                        address = props.get(field, "")
                        if address.startswith("10."):
                            self.host_ips[fp.split("/")[1].split(".")[0]][address] += 1
        self.minimum = int(min(self.primary_times))
        self.maximum = max(self.primary_times)
        self.label_hash = hashlib.sha256((root / "Label.json").read_bytes()).hexdigest()
        self.index_hash = hashlib.sha256((root / "Label_Index.json").read_bytes()).hexdigest()


class Environment:
    def __init__(self, number, seed, base):
        self.salt = f"{seed}/{number}"
        rng = random.Random(self.salt)
        self.domain = f"{rng.choice(['marsh', 'cedar', 'ridge', 'harbor'])}{rng.randrange(10, 99)}.local"
        self.site = rng.choice(["NTH", "EST", "WST", "STH"]) + str(rng.randrange(10, 99))
        self.names = {}
        for role, old in ROLES.items():
            prefix = {"ws": "WK", "ws2": "ENG", "ws3": "HR", "linux": "APP", "sensor": "NET"}.get(role, role.upper())
            self.names[role] = f"{prefix}-{self.site}-{rng.randrange(2, 80):02d}"
        self.ip_cache = {}
        self.ext = f"198.51.100.{rng.randrange(1, 255)}"
        self.drop = f"203.0.113.{rng.randrange(1, 255)}"
        self.used_ips = {self.ext, self.drop}
        self.ips = {}
        for role, old_ip in FALLBACK_IPS.items():
            seen = base.host_ips.get(ROLES[role], {})
            actual = max(seen, key=seen.get) if seen else old_ip
            self.ips[role] = self.ip(actual)
        self.token = rng.choice(["telemetry", "catalog", "reports", "inventory", "storage", "metrics"]) + str(rng.randrange(100, 999))
        target = datetime(2026, 7, 1, tzinfo=timezone.utc) + timedelta(days=number * 3)
        self.delta = int(target.timestamp()) - base.minimum
        self.start = base.minimum + self.delta + rng.randrange(3600, 7200)
        self.replacements = {old: self.names[role] for role, old in ROLES.items()}
        self.replacements.update({"example.local": self.domain, "EXAMPLE": self.domain.split(".")[0].upper()})
        self.replace_re = re.compile("|".join(re.escape(key) for key in sorted(self.replacements, key=len, reverse=True)))
        self.tokens = {"@DOMAIN@": self.domain, "@TOKEN@": self.token, "@EXT@": self.ext, "@DROP@": self.drop}
        self.tokens["@DOMAIN_DN@"] = ",".join("DC=" + part for part in self.domain.split("."))
        self.tokens.update({f"@{role.upper()}_IP@": value for role, value in self.ips.items()})

    def ip(self, value):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return value
        if address.is_loopback or address.is_multicast or address.is_unspecified or ":" in value:
            return value
        if value.startswith("10.20."):
            return value.replace("10.20.", f"10.{80 + int(self.salt.split('/')[-1])}.", 1)
        if address.is_private and not any(value.startswith(p) for p in ("192.0.2.", "198.51.100.", "203.0.113.")):
            return value
        if value not in self.ip_cache:
            start = int(digest(self.salt + value)[:8], 16) % 762
            for offset in range(762):
                slot = (start + offset) % 762
                candidate = ["192.0.2", "198.51.100", "203.0.113"][slot // 254] + f".{slot % 254 + 1}"
                if candidate not in self.used_ips:
                    self.used_ips.add(candidate)
                    self.ip_cache[value] = candidate
                    break
            else:
                raise ValueError("More external addresses than the documentation address pool")
        return self.ip_cache[value]

    def text(self, value):
        value = self.replace_re.sub(lambda match: self.replacements[match[0]], value)
        pieces, start = [], 0
        for protected in PROTECTED_TEXT_RE.finditer(value):
            pieces.append(IP_RE.sub(lambda match: self.ip(match[0]), value[start:protected.start()]))
            pieces.append(protected[0])
            start = protected.end()
        pieces.append(IP_RE.sub(lambda match: self.ip(match[0]), value[start:]))
        return "".join(pieces)

    def spec(self, value):
        if isinstance(value, dict):
            return {key: self.spec(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.spec(item) for item in value]
        if isinstance(value, str):
            for key, replacement in self.tokens.items():
                value = value.replace(key, replacement)
            return value
        return value

    def shift_iso(self, match):
        original = match[0]
        shifted = datetime.strptime(original[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S") + timedelta(seconds=self.delta)
        return shifted.strftime("%Y-%m-%d") + original[10] + shifted.strftime("%H:%M:%S") + original[19:]

    def raw(self, fp, raw):
        raw = self.text(raw)
        raw = ISO_RE.sub(self.shift_iso, raw)
        if fp.endswith(".json"):
            obj = json.loads(raw)
            if "timestamp_ms" in obj:
                obj["timestamp_ms"] += self.delta * 1000
            elif "ts" in obj:
                obj["ts"] = float(obj["ts"]) + self.delta
            for key in ("certificate.not_valid_before", "certificate.not_valid_after", "thisUpdate", "nextUpdate", "revoketime", "compile_ts", "produced_at", "this_update", "next_update"):
                if isinstance(obj.get(key), (int, float)) and obj[key] > 100000000:
                    obj[key] += self.delta
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        elif fp.endswith(".bash_history"):
            lines = raw.split("\n")
            lines[0] = "#" + str(int(lines[0][1:]) + self.delta)
            raw = "\n".join(lines)
        elif fp.endswith(".xml"):
            raw = re.sub(r">\s+<", "><", raw)
        elif "access" in fp:
            raw = WEB_TS_RE.sub(lambda match: "[" + (datetime.strptime(match[1], "%d/%b/%Y:%H:%M:%S %z") + timedelta(seconds=self.delta)).strftime("%d/%b/%Y:%H:%M:%S %z") + "]", raw)
        return raw

    def path(self, fp):
        return self.replace_re.sub(lambda match: self.replacements[match[0]], fp)


class Renderer:
    def __init__(self, env, specs):
        self.env = env
        self.specs = specs
        self.processes = defaultdict(list)
        for event in specs:
            if event["kind"] == "process":
                self.processes[(event["host"], event["pid"])].append(event)
        for values in self.processes.values():
            values.sort(key=lambda event: event["t"])
        self.capture_phases = {}
        if getattr(env, "v2", False):
            buckets = defaultdict(set)
            for event in specs:
                buckets[(event["host"], int(event["t"]))].add(event["t"])
            for (host, second), times in buckets.items():
                ordered = sorted(times)
                rng = random.Random(f"{env.salt}/{host}/{second}/capture-order")
                for rank, moment in enumerate(ordered):
                    # Ordered bins retain same-second causal order and remove
                    # the integer-vs-continuous authoring-time fingerprint.
                    self.capture_phases[(host, moment)] = (rank + .25 + .5 * rng.random()) / len(ordered)

    def noise(self, event, field):
        # Do not include step, tactic, reason, or any label in the random seed.
        return random.Random(f"{self.env.salt}/{event['host']}/{event['t']}/{event.get('pid', 0)}/{event['kind']}/{field}")

    def file_hash(self, event, path):
        if event.get("sha256"):
            return event["sha256"]
        name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return digest(f"offline-content/{self.env.domain}/{name}/{event.get('content_version', 'release-1')}")

    def identity(self, event, pid=None):
        pid = event.get("pid", 0) if pid is None else pid
        matches = [item for item in self.processes.get((event["host"], pid), []) if item["t"] <= event["t"]]
        if pid == event.get("pid") and event.get("instance"):
            matches = [item for item in matches if item.get("instance") == event["instance"]]
        instance = (matches[-1].get("instance") or str(matches[-1]["t"])) if matches else "preexisting"
        return guid(f"{self.env.salt}/{event['host']}/{pid}/{instance}")

    def xml(self, event, event_id, data, channel="sysmon", offset=0):
        ts = self.env.start + event["t"] + offset
        host = self.env.names[event["host"]] + "." + self.env.domain
        sysmon = channel == "sysmon"
        provider = "Microsoft-Windows-Sysmon" if sysmon else "Microsoft-Windows-Security-Auditing"
        provider_guid = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}" if sysmon else "{54849625-5478-4994-a5ba-3e3b0328c30d}"
        log = "Microsoft-Windows-Sysmon/Operational" if sysmon else "Security"
        version = ({1: 5, 3: 5, 22: 5, 5: 3, 7: 3, 10: 3, 11: 2, 13: 2}.get(event_id, 0)
                   if sysmon else {4624: 2, 4688: 2, 4698: 1}.get(event_id, 0))
        level = 4 if sysmon else 0
        keywords = "0x8000000000000000" if sysmon else "0x8020000000000000"
        row = int(digest(f"{self.env.salt}/{host}/{ts}/{event_id}")[:7], 16)
        service_pid = 1300 + int(digest(self.env.salt + host + channel)[:4], 16) % 6000
        thread_id = service_pid + self.noise(event, "xml-thread").randrange(1, 96)
        metadata = f'<System><Provider Name="{provider}" Guid="{provider_guid}"/><EventID>{event_id}</EventID><Version>{version}</Version><Level>{level}</Level><Task>{event_id}</Task><Opcode>0</Opcode><Keywords>{keywords}</Keywords><TimeCreated SystemTime="{windows_stamp(ts)}"/><EventRecordID>{row}</EventRecordID><Correlation/><Execution ProcessID="{service_pid}" ThreadID="{thread_id}"/><Channel>{log}</Channel><Computer>{host}</Computer><Security UserID="S-1-5-18"/></System>'
        if sysmon:
            data = {"RuleName": "-", "UtcTime": stamp(ts).replace("T", " ").rstrip("Z"), **data}
        body = "".join(f'<Data Name={quoteattr(str(key))}>{escape(str(value))}</Data>' for key, value in data.items())
        raw = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">' + metadata + "<EventData>" + body + "</EventData></Event>"
        return f"data/{host}/windows_event_{channel}.xml", ts, raw

    def ecar(self, event, obj, action, properties, offset=0):
        ts = self.env.start + event["t"] + offset
        pid = event.get("pid")
        proc = self.identity(event)
        if obj == "PROCESS" and action == "OPEN":
            oid = self.identity(event, event["target_pid"])
        elif obj == "PROCESS":
            oid = proc
        elif obj == "FILE":
            oid = guid(f"{self.env.salt}/{event['host']}/{properties.get('file_path')}")
        else:
            oid = guid(f"{self.env.salt}/{event['host']}/{ts}/{obj}/{pid}/{json.dumps(properties, sort_keys=True)}")
        row = {"timestamp_ms": round(ts * 1000), "id": guid(f"{self.env.salt}/{ts}/{event['host']}/{obj}/{action}/{pid}/{json.dumps(properties, sort_keys=True)}"),
               "hostname": self.env.names[event["host"]], "object": obj, "action": action, "objectID": oid}
        if obj == "PROCESS" and action == "CREATE":
            row["actorID"] = self.identity(event, event.get("ppid", 0))
        elif pid is not None:
            row["actorID"] = proc
        if pid is not None:
            row.update(pid=pid, tid=pid + self.noise(event, "thread").randrange(0, 32))
        if "ppid" in event:
            row["ppid"] = event["ppid"]
        if "user" in event:
            row["principal"] = event["user"]
        row["properties"] = {key: value for key, value in properties.items() if value is not None}
        return self.json(event["host"], "ecar", row, ts)

    def json(self, role, name, row, ts):
        host = self.env.names[role]
        if role != "sensor":
            host += "." + self.env.domain
        return f"data/{host}/{name}.json", ts, json.dumps(row, ensure_ascii=False, separators=(",", ":"))

    def effective(self, event, seen=None):
        """Resolve a process instance's principal and session before rendering."""
        event = dict(event)
        kind, role = event["kind"], event["host"]
        seen = set() if seen is None else set(seen)
        key = (role, event.get("pid"), event.get("t"), kind)
        if key in seen:
            return event
        seen.add(key)
        previous = [item for item in self.processes.get((role, event.get("pid")), []) if item["t"] <= event["t"]]
        if event.get("instance"):
            previous = [item for item in previous if item.get("instance") == event["instance"]]
        if previous and kind != "process":
            origin = self.effective(previous[-1], seen)
            for field in ("image", "user", "logon_id", "integrity"):
                if field in origin:
                    event.setdefault(field, origin[field])
        if kind == "process" and event.get("ppid") != event.get("pid"):
            parents = [item for item in self.processes.get((role, event.get("ppid")), []) if item["t"] <= event["t"]]
            if parents:
                parent = self.effective(parents[-1], seen)
                event.setdefault("parent_cmd", parent.get("cmd", event.get("parent", "")))
                if event.get("user") == parent.get("user"):
                    for field in ("logon_id", "integrity"):
                        if field in parent:
                            event.setdefault(field, parent[field])
        if "user" in event and "logon_id" not in event:
            sessions = [item for item in self.specs if item["kind"] == "login" and item["host"] == role and item.get("user") == event["user"] and item["t"] <= event["t"]]
            if sessions:
                session = max(sessions, key=lambda item: item["t"])
                event["logon_id"] = session.get("logon_id", hex(100000 + int(session["t"])))
            elif event["user"] not in {"SYSTEM", "root", "NT AUTHORITY\\SYSTEM"}:
                event["logon_id"] = "0x" + digest(self.env.salt + role + event["user"])[:6]
        return event

    def _render(self, event):
        event = self.effective(event)
        kind, role = event["kind"], event["host"]
        ts = self.env.start + event["t"]
        linux = role in LINUX_ROLES
        if kind == "network":
            event.setdefault("tls", event.get("port") in (443, 8443, 9443))
        defaults = ["ecar"] if linux else ["ecar", "sysmon", "security"]
        sources = event.get("sources", defaults)
        rows = []
        image = event.get("image", "")
        pid = event.get("pid", 0)
        user = event.get("user", "root" if linux else "SYSTEM")
        event.setdefault("user", user)
        if not linux:
            event.setdefault("integrity", "System" if user.upper() in {"SYSTEM", "NT AUTHORITY\\SYSTEM"} else "Medium")
        procguid = "{" + self.identity(event) + "}"
        props = {"image_path": image, "logon_id": event.get("logon_id", "0x3e7")}
        data = {"ProcessGuid": procguid, "ProcessId": pid, "Image": image, "User": user}
        if kind == "process":
            props.update(command_line=event["cmd"], parent_image_path=event["parent"])
            if "ecar" in sources:
                rows.append(self.ecar(event, "PROCESS", "CREATE", props))
            name = image.rsplit("\\", 1)[-1]
            company = event.get("company", "Microsoft Corporation" if image.lower().startswith(("c:\\windows\\", "c:\\program files\\microsoft")) else "-")
            data.update(CommandLine=event["cmd"], ParentProcessGuid="{" + self.identity(event, event["ppid"]) + "}", ParentProcessId=event["ppid"], ParentImage=event["parent"], ParentCommandLine=event.get("parent_cmd", event["parent"]), CurrentDirectory=event.get("cwd", "C:\\Windows\\System32\\"), LogonGuid="{" + guid(self.env.salt + event.get("logon_id", user)) + "}", LogonId=event.get("logon_id", "0x3e7"), TerminalSessionId=1, IntegrityLevel=event.get("integrity", "Medium"), Hashes="SHA256=" + self.file_hash(event, image), OriginalFileName=name, Description=event.get("description", name), Company=company, Product=event.get("product", "Microsoft Windows Operating System" if company == "Microsoft Corporation" else name), FileVersion=event.get("file_version", "10.0.22621.1" if company == "Microsoft Corporation" else "1.4.2.0"))
            if "sysmon" in sources and not linux:
                rows.append(self.xml(event, 1, data, offset=.012))
            if "security" in sources and not linux:
                rows.append(self.xml(event, 4688, {"SubjectUserSid": "S-1-5-21-1001-1002-1003-1105", "SubjectUserName": user, "SubjectDomainName": self.env.domain.split(".")[0].upper(), "SubjectLogonId": event.get("logon_id", "0x3e7"), "NewProcessId": hex(pid), "NewProcessName": image, "TokenElevationType": "%%1937", "ProcessId": hex(event["ppid"]), "ParentProcessName": event["parent"], "CommandLine": event["cmd"]}, "security", .006))
            if "bash" in sources:
                rows.extend(self._render({**event, "kind": "bash"}))
        elif kind == "end":
            if "ecar" in sources:
                rows.append(self.ecar(event, "PROCESS", "TERMINATE", props))
            if not linux and "sysmon" in sources:
                rows.append(self.xml(event, 5, data, offset=.004))
            if not linux and "security" in sources:
                rows.append(self.xml(event, 4689, {"SubjectUserName": user, "SubjectLogonId": event.get("logon_id", "0x3e7"), "ProcessId": hex(pid), "ProcessName": image, "Status": "0x0"}, "security", .009))
        elif kind in {"file", "module", "registry"}:
            path = event["path"]
            obj, action, field, eid, xmlfield = {
                "file": ("FILE", event.get("action", "CREATE"), "file_path", 11, "TargetFilename"),
                "module": ("MODULE", "LOAD", "file_path", 7, "ImageLoaded"),
                "registry": ("REGISTRY", "MODIFY", "registry_key", 13, "TargetObject"),
            }[kind]
            props[field] = path
            data[xmlfield] = path
            if kind == "registry":
                props["registry_value"] = event["value"]
                data.update(Details=event["value"], EventType="SetValue")
            if kind == "module":
                system_library = path.lower().startswith("c:\\windows\\")
                signed = event.get("signed", system_library)
                signed = str(signed).lower()
                data.update(Hashes="SHA256=" + self.file_hash(event, path), Signed=signed, Signature=event.get("signer", "Microsoft Windows" if signed == "true" else "-"), SignatureStatus="Valid" if signed == "true" else "Unavailable")
            if "ecar" in sources:
                rows.append(self.ecar(event, obj, action, props))
            # Sysmon 11 is FileCreate, never evidence of file READ/MODIFY.
            if "sysmon" in sources and not linux and (kind != "file" or action == "CREATE"):
                rows.append(self.xml(event, eid, data, offset=.008))
        elif kind == "access":
            targetguid = self.identity(event, event["target_pid"])
            props.update(target_pid=event["target_pid"], target_image_path=event["target_image"], target_process_uuid=targetguid, granted_access=event["mask"])
            if "ecar" in sources:
                rows.append(self.ecar(event, "PROCESS", "OPEN", props))
            if "sysmon" in sources and not linux:
                rows.append(self.xml(event, 10, {"SourceProcessGUID": procguid, "SourceProcessId": pid, "SourceThreadId": pid + 1, "SourceImage": image, "TargetProcessGUID": "{" + targetguid + "}", "TargetProcessId": event["target_pid"], "TargetImage": event["target_image"], "GrantedAccess": event["mask"], "CallTrace": event.get("call_trace", "C:\\Windows\\SYSTEM32\\ntdll.dll+9d124"), "SourceUser": user, "TargetUser": "NT AUTHORITY\\SYSTEM"}, offset=.007))
        elif kind == "login":
            session = event.get("logon_id", hex(100000 + int(event["t"])))
            src = event["src"]
            if "ecar" in sources:
                rows.append(self.ecar(event, "USER_SESSION", "LOGIN", {"src_ip": src, "outcome": "success", "logon_id": session, "session_id": guid(self.env.salt + session + role), "session_type": str(event.get("logon_type", 3))}))
            if linux and ("syslog" in sources or "sources" not in event):
                rows.extend(self._render({**event, "kind": "syslog", "program": "sshd", "msg": f"Accepted publickey for {user} from {src} port {event.get('src_port', 51028)} ssh2: ED25519 SHA256:{digest(self.env.salt + user)[:43]}"}))
            elif "security" in sources:
                source_role = next((key for key, value in self.env.ips.items() if value == src), None)
                workstation = self.env.names[source_role] if source_role else "-"
                rows.append(self.xml(event, 4624, {"SubjectUserSid": "S-1-5-18", "SubjectUserName": self.env.names[role] + "$", "SubjectDomainName": self.env.domain, "SubjectLogonId": "0x3e7", "TargetUserSid": "S-1-5-21-1001-1002-1003-1105", "TargetUserName": user, "TargetDomainName": self.env.domain, "TargetLogonId": session, "LogonType": str(event.get("logon_type", 3)), "LogonProcessName": "Advapi", "AuthenticationPackageName": "Negotiate", "WorkstationName": workstation, "LogonGuid": "{" + guid(self.env.salt + session) + "}", "ProcessId": "0x3b8", "ProcessName": "C:\\Windows\\System32\\lsass.exe", "IpAddress": src, "IpPort": event.get("src_port", 51028), "KeyLength": 0}, "security", .005))
                if event.get("privileged"):
                    rows.append(self.xml(event, 4672, {"SubjectUserName": user, "SubjectLogonId": session, "PrivilegeList": "SeDebugPrivilege SeBackupPrivilege SeRestorePrivilege"}, "security", .008))
        elif kind == "network":
            src = event.get("src", self.env.ips[role])
            dst, port = event["dst"], int(event["port"])
            sport = event.get("src_port", 49152 + int(digest(f"{self.env.salt}/{role}/{event['t']}/{pid}")[:4], 16) % 15000)
            proto, service = event.get("protocol", "tcp"), ("ssl" if event.get("tls") else event.get("service", "http" if event.get("uri") else "-"))
            props.update(src_ip=src, src_port=str(sport), dst_ip=dst, dst_port=str(port), protocol=proto, direction="OUTBOUND")
            if "ecar" in sources:
                rows.append(self.ecar(event, "FLOW", "CONNECT", props))
            if not linux and "sysmon" in sources:
                rows.append(self.xml(event, 3, {**data, "Protocol": proto, "Initiated": "true", "SourceIsIpv6": "false", "SourceIp": src, "SourceHostname": self.env.names[role], "SourcePort": sport, "SourcePortName": "-", "DestinationIsIpv6": "false", "DestinationIp": dst, "DestinationHostname": event.get("sni", "-"), "DestinationPort": port, "DestinationPortName": service}, offset=.003))
            if "zeek" in sources or "sources" not in event:
                uid = "C" + digest(f"{self.env.salt}/{role}/{ts}/{src}/{sport}/{dst}/{port}/{pid}")[:19]
                fuid = "F" + digest(uid + "/file")[:18]
                cert = "F" + digest(uid + "/cert")[:18]
                zeek = {"ts": ts + .02, "uid": uid, "id.orig_h": src, "id.orig_p": sport, "id.resp_h": dst, "id.resp_p": port}
                rng = self.noise(event, "transport")
                outbytes, inbytes = event.get("body_bytes", rng.randrange(100, 5000)), event.get("response_bytes", rng.randrange(100, 18000))
                orig_pkts, resp_pkts = max(3, outbytes // 1460 + 2), max(3, inbytes // 1460 + 2)
                rows.append(self.json("sensor", "conn", {**zeek, "proto": proto, "service": service, "duration": event.get("duration", round(rng.lognormvariate(0, 1.1), 6)), "orig_bytes": outbytes, "resp_bytes": inbytes, "conn_state": "SF", "local_orig": True, "local_resp": dst.startswith(("10.", "172.16.", "192.168.")), "missed_bytes": 0, "history": "ShADadfF" if proto == "tcp" else "Dd", "orig_pkts": orig_pkts, "resp_pkts": resp_pkts, "orig_ip_bytes": outbytes + 40 * orig_pkts, "resp_ip_bytes": inbytes + 40 * resp_pkts, "ip_proto": 6 if proto == "tcp" else 17}, ts + .02))
                if event.get("uri") and (not event.get("tls") or event.get("http_visible")):
                    is_upload = event.get("method", "GET") in {"POST", "PUT"}
                    row = {**zeek, "trans_depth": 1, "method": event.get("method", "GET"), "host": event.get("sni", dst), "uri": event["uri"], "referrer": "-", "version": "1.1", "user_agent": event.get("ua", "curl/8.5.0"), "request_body_len": outbytes if is_upload else 0, "response_body_len": inbytes, "status_code": event.get("status", 200), "status_msg": "OK", "tags": [], "orig_fuids" if is_upload else "resp_fuids": [fuid]}
                    rows.append(self.json("sensor", "http", row, ts + .02))
                    rows.append(self.json("sensor", "files", {"ts": ts + .04, "fuid": fuid, "tx_hosts": [src if is_upload else dst], "rx_hosts": [dst if is_upload else src], "conn_uids": [uid], "source": "HTTP", "is_orig": is_upload, "seen_bytes": outbytes if is_upload else inbytes, "total_bytes": outbytes if is_upload else inbytes, "missing_bytes": 0, "mime_type": event.get("mime", "application/octet-stream"), "filename": event.get("filename", "-")}, ts + .04))
                if event.get("tls"):
                    sni = event.get("sni")
                    subject = f"CN={sni or dst}"
                    tls_version = event.get("tls_version", "TLSv12")
                    issuer = "CN=" + self.noise(event, "issuer").choice(["Organization Intermediate CA", "Network Services Issuing CA", "Public Web Intermediate 04"])
                    ssl = {**zeek, "version": tls_version, "cipher": "TLS_AES_256_GCM_SHA384" if tls_version == "TLSv13" else "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "curve": "x25519", "resumed": False, "established": True}
                    if tls_version != "TLSv13" or event.get("tls_decrypted"):
                        ssl.update(cert_chain_fuids=[cert], client_cert_chain_fuids=[], subject=subject, issuer=issuer, validation_status="ok")
                    if sni:
                        ssl["server_name"] = sni
                    rows.append(self.json("sensor", "ssl", ssl, ts + .02))
                    if tls_version != "TLSv13" or event.get("tls_decrypted"):
                        rows.append(self.json("sensor", "x509", {"ts": ts + .021, "id": cert, "certificate.version": 3, "certificate.serial": digest(cert)[:32], "certificate.subject": subject, "certificate.issuer": issuer, "certificate.not_valid_before": self.env.start - 864000, "certificate.not_valid_after": self.env.start + 7776000, "certificate.key_alg": "rsaEncryption", "certificate.sig_alg": "sha256WithRSAEncryption", "certificate.key_type": "rsa", "certificate.key_length": 2048, "san.dns" if sni else "san.ip": [sni or dst], "basic_constraints.ca": False}, ts + .021))
                        cert_bytes = self.noise(event, "cert-size").randrange(970, 1900)
                        rows.append(self.json("sensor", "files", {"ts": ts + .021, "fuid": cert, "tx_hosts": [dst], "rx_hosts": [src], "conn_uids": [uid], "source": "SSL", "is_orig": False, "seen_bytes": cert_bytes, "total_bytes": cert_bytes, "missing_bytes": 0, "mime_type": "application/x-x509-user-cert"}, ts + .021))
        elif kind == "dns":
            query, answers = event["query"], event.get("answers", [])
            if "ecar" in sources:
                rows.append(self.ecar(event, "FLOW", "CONNECT", {**props, "src_ip": self.env.ips[role], "dst_ip": self.env.ips["dc"], "dst_port": "53", "protocol": "udp", "direction": "OUTBOUND"}))
            if "sysmon" in sources and not linux:
                rows.append(self.xml(event, 22, {**data, "QueryName": query, "QueryStatus": 0, "QueryResults": ";".join(answers)}, offset=.006))
            if "zeek" in sources or "sources" not in event:
                uid = "C" + digest(f"{self.env.salt}/{role}/{ts}/{query}")[:19]
                qtype = event.get("qtype", "A")
                rows.append(self.json("sensor", "dns", {"ts": ts + .015, "uid": uid, "id.orig_h": self.env.ips[role], "id.orig_p": 53000 + int(event["t"]) % 1000, "id.resp_h": self.env.ips["dc"], "id.resp_p": 53, "proto": "udp", "trans_id": int(digest(uid)[:4], 16), "rtt": .012, "query": query, "qclass": 1, "qclass_name": "C_INTERNET", "qtype": {"A": 1, "AAAA": 28, "TXT": 16, "SRV": 33, "PTR": 12}[qtype], "qtype_name": qtype, "rcode": 0, "rcode_name": "NOERROR", "AA": False, "TC": False, "RD": True, "RA": True, "Z": 0, "answers": answers, "TTLs": [60] * len(answers), "rejected": False}, ts + .015))
        elif kind == "win_event":
            win_data = dict(event["data"])
            if event["event_id"] in (4698, 4702) and win_data.get("TaskContent"):
                win_data["TaskContent"] = self.task_content(event, win_data)
            rows.append(self.xml(event, event["event_id"], win_data, event.get("channel", "security")))
        elif kind == "bash":
            host = self.env.names[role] + "." + self.env.domain
            rows.append((f"data/{host}/bash_history/{user}.bash_history", ts, f"#{int(ts)}\n{event['cmd']}"))
        elif kind == "syslog":
            host = self.env.names[role]
            rows.append((f"data/{host}.{self.env.domain}/syslog.log", ts, f"<86>1 {stamp(ts)} {host} {event['program']} {pid} - - {event['msg']}"))
        elif kind == "web":
            host = self.env.names[role] + "." + self.env.domain
            when = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
            raw = f'{event["src"]} - - [{when}] "{event.get("method", "GET")} {event["uri"]} HTTP/1.1" {event.get("status", 200)} {event.get("bytes", 537)} "{event.get("referer", "-")}" "{event.get("ua", "Mozilla/5.0")}"'
            rows.append((f"data/{host}/web_access.log", ts, raw))
        else:
            raise ValueError(f"Unknown event kind {kind!r}")
        if not rows:
            raise ValueError(f"Event produced no evidence: {event}")
        return rows

    def task_content(self, event, data):
        """Complete the actual Task Scheduler definition, not a fake excerpt."""
        task = ET.fromstring(data["TaskContent"])
        for node in task.iter():
            node.tag = node.tag.rsplit("}", 1)[-1]
        task.set("version", "1.4")
        principals = task.find("Principals")
        if principals is None:
            principals = ET.SubElement(task, "Principals")
        principal = principals.find("Principal")
        if principal is None:
            principal = ET.SubElement(principals, "Principal", id="Author")
        principal.set("id", principal.get("id", "Author"))
        if principal.find("UserId") is None:
            ET.SubElement(principal, "UserId").text = data.get("SubjectUserName", event.get("user", "SYSTEM"))
        if principal.find("LogonType") is None:
            ET.SubElement(principal, "LogonType").text = "InteractiveToken"
        if principal.find("RunLevel") is None:
            ET.SubElement(principal, "RunLevel").text = "LeastPrivilege"
        for trigger in task.findall("Triggers/*"):
            if trigger.find("Enabled") is None:
                ET.SubElement(trigger, "Enabled").text = "true"
            if trigger.tag == "CalendarTrigger" and trigger.find("StartBoundary") is None:
                ts = self.env.start + event["t"]
                boundary = int(ts // 86400) * 86400 + 10 * 3600
                if boundary < ts:
                    boundary += 86400
                ET.SubElement(trigger, "StartBoundary").text = stamp(boundary).split(".")[0] + "Z"
            trigger_order = {key: i for i, key in enumerate(("Repetition", "ExecutionTimeLimit", "StartBoundary", "EndBoundary", "Enabled", "RandomDelay", "ScheduleByDay", "UserId"))}
            trigger[:] = sorted(trigger, key=lambda node: trigger_order.get(node.tag, 99))
        principal_order = {key: i for i, key in enumerate(("UserId", "LogonType", "RunLevel"))}
        principal[:] = sorted(principal, key=lambda node: principal_order.get(node.tag, 99))
        settings = task.find("Settings")
        if settings is None:
            settings = ET.SubElement(task, "Settings")
        for key, value in {"MultipleInstancesPolicy": "IgnoreNew", "AllowStartOnDemand": "true",
                           "StartWhenAvailable": "true", "Enabled": "true", "ExecutionTimeLimit": "PT1H"}.items():
            if settings.find(key) is None:
                ET.SubElement(settings, key).text = value
        actions = task.find("Actions")
        if actions is not None:
            actions.set("Context", principal.get("id"))
        order = {name: i for i, name in enumerate(("RegistrationInfo", "Triggers", "Principals", "Settings", "Actions"))}
        task[:] = sorted(task, key=lambda node: order.get(node.tag, 99))
        # A default namespace preserves readable source without ns0 prefixes.
        task.set("xmlns", "http://schemas.microsoft.com/windows/2004/02/mit/task")
        return ET.tostring(task, encoding="unicode")

    def render(self, event):
        if not getattr(self.env, "v2", False):
            return self._render(event)
        event = dict(event)
        if event["kind"] == "network":
            event.setdefault("tls_version", self.noise(event, "tls-version").choice(["TLSv12", "TLSv12", "TLSv13"]))
        rows = self._render(event)
        output = []
        logical_time = self.env.start + event["t"]
        # Authoring recipes use integer seconds, workload scheduling uses
        # continuous time. Normalize both through the SAME subsecond capture
        # policy, so precision/phase cannot identify authored challenge events.
        phase = self.capture_phases.get((event["host"], event["t"]), self.noise(event, "capture-phase").random())
        phase_adjustment = phase - (logical_time % 1)
        for fp, ts, raw in rows:
            source = ("sysmon" if fp.endswith("sysmon.xml") else "security" if fp.endswith("security.xml")
                      else "ecar" if fp.endswith("ecar.json") else "bash" if fp.endswith("bash_history")
                      else "syslog" if fp.endswith("syslog.log") else "web" if fp.endswith("web_access.log") else "zeek")
            offset = self.env.clock_offsets.get(source, 0) + phase_adjustment
            ts += offset
            if fp.endswith(".xml"):
                raw = re.sub(r'SystemTime="[^"]+"', 'SystemTime="' + windows_stamp(ts) + '"', raw)
                raw = re.sub(r'(<Data Name="UtcTime">)[^<]*(</Data>)', lambda m: m[1] + stamp(ts).replace("T", " ").rstrip("Z") + m[2], raw)
                if source == "security" and self.env.omit_security_commandline:
                    raw = re.sub(r'<Data Name="CommandLine">.*?</Data>', '<Data Name="CommandLine"></Data>', raw)
                if self.env.reverse_xml_fields:
                    raw = re.sub(r'(<EventData>)(.*?)(</EventData>)', lambda m: m[1] + ''.join(re.findall(r'<Data\b.*?</Data>', m[2])[::-1]) + m[3], raw)
            elif fp.endswith(".json"):
                obj = json.loads(raw)
                if "timestamp_ms" in obj:
                    obj["timestamp_ms"] = round(ts * 1000)
                else:
                    obj["ts"] = round(ts, 6)
                raw = json.dumps(obj, ensure_ascii=False, separators=self.env.json_separators)
            elif source == "syslog":
                raw = ISO_RE.sub(lambda m: stamp(ts), raw, count=1)
            elif source == "bash":
                raw = re.sub(r'^#\d+', "#" + str(int(ts)), raw)
            elif source == "web":
                when = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
                raw = WEB_TS_RE.sub("[" + when + "]", raw)
            output.append((fp, ts, raw))
        return output


def check_recipe(recipe):
    stepnames = list(recipe["steps"])
    if stepnames != [f"S{i}" for i in range(1, len(stepnames) + 1)]:
        raise ValueError(f"Non-contiguous steps: {recipe['key']}")
    covered = set()
    for event in recipe["events"]:
        if event["host"] not in ROLES:
            raise ValueError(f"Unknown host role: {event['host']}")
        if not isinstance(event.get("ta"), list):
            raise ValueError("Every recipe event needs a ta array")
        if event.get("step"):
            if event["step"] not in recipe["steps"]:
                raise ValueError(f"Unknown step: {event['step']}")
            covered.add(event["step"])
        elif event["ta"]:
            raise ValueError("Negative events must have empty tactics")
        if any(not re.fullmatch(r"TA\d{4}", value) for value in event["ta"]):
            raise ValueError("Invalid tactic")
        if not 0 <= event["t"] <= recipe.get("window_seconds", 14 * 86400):
            raise ValueError("Event time outside allowed window")
    if covered != set(stepnames):
        raise ValueError(f"Steps without events: {set(stepnames) - covered}")


def make_blind(scene, target):
    target.mkdir(parents=True, exist_ok=False)
    for source in sorted(scene.rglob("*")):
        if source.is_dir() or source.name == "Label.json":
            continue
        dest = target / source.relative_to(scene)
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(source, dest)
        except OSError:
            shutil.copy2(source, dest)


def build_scene(root, scene_name, number, seed, recipe, base, limit=None):
    check_recipe(recipe)
    env = Environment(number, seed, base)
    specs = env.spec(copy.deepcopy(recipe["events"]))
    scene = root / "scenes" / scene_name
    scene.mkdir(parents=True, exist_ok=False)
    # Keep a contiguous time prefix across all sources. The CLI defaults to
    # 200,000 background records; --full-background keeps every negative.
    threshold = None
    if limit:
        times = sorted(ts for records in base.records.values() for ts, _ in records)
        threshold = times[min(limit, len(times)) - 1]
        # Fit the entire recipe into the retained continuous observation window.
        # Scaling preserves relative ordering and delay ratios. Tiny debugging
        # windows may no longer retain the original absolute hour-scale delays.
        maximum = max(event["t"] for event in specs)
        span = max(1, threshold - times[0])
        env.start = times[0] + env.delta + min(900, span * .02)
        factor = min(1, span * .95 / max(1, maximum))
        for event in specs:
            event["t"] = round(event["t"] * factor, 3)
        time_scale = factor
    else:
        time_scale = 1
    renderer = Renderer(env, specs)
    grouped = defaultdict(list)
    retained = 0
    for fp, records in base.records.items():
        outpath = env.path(fp)
        for ts, raw in records:
            if threshold is None or ts <= threshold:
                grouped[outpath].append((ts + env.delta, env.raw(fp, raw), None))
                retained += 1
    audit_events = []
    for number_event, event in enumerate(specs):
        audit_events.append({"spec": event, "physical_ids": []})
        for fp, ts, raw in renderer.render(event):
            grouped[fp].append((ts, raw, number_event))
    index, positive_ids = {}, []
    ta, steps = defaultdict(list), {name: [] for name in recipe["steps"]}
    source_counts = {}
    for fp, records in sorted(grouped.items()):
        records.sort(key=lambda row: row[0])
        output = scene / fp
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", encoding="utf-8", newline="\n") as stream:
            if output.suffix == ".xml":
                stream.write('<?xml version="1.0" encoding="utf-8"?>\n<Events>\n')
            for ordinal, (_, raw, event_number) in enumerate(records, 1):
                stream.write(raw + "\n")
                # IDs depend only on neutral scene salt and physical location,
                # not on attack membership, scenario family, or source IDs.
                rid = "pr-" + digest(f"{env.salt}/{fp}/{ordinal}")[:24]
                if rid in index:
                    raise ValueError("Physical ID collision")
                index[rid] = {"filepath": fp, "linenumber": ordinal}
                if event_number is not None:
                    entry = audit_events[event_number]
                    entry["physical_ids"].append(rid)
                    event = entry["spec"]
                    if event.get("step"):
                        positive_ids.append(rid)
                        steps[event["step"]].append(rid)
                        for tactic in event["ta"]:
                            ta[tactic].append(rid)
            if output.suffix == ".xml":
                stream.write("</Events>\n")
        source_counts[fp] = len(records)
    label = {"ta_physical_ids": dict(sorted(ta.items())), "physical_id_set": positive_ids, "storyline_attack_steps": steps}
    dump(scene / "Label_Index.json", index)
    dump(scene / "Label.json", label)
    make_blind(scene, root / "blind" / scene_name)
    background = {"source_scene": base.root.name, "source_records": base.source_count, "removed_positive_records": base.excluded, "retained_negative_records": retained, "source_label_sha256": base.label_hash, "source_index_sha256": base.index_hash, "time_shift_seconds": env.delta, "background_limit": limit, "recipe_time_scale": time_scale}
    metadata = {"scene": scene_name, "key": recipe["key"], "title": recipe["title"], "focus": recipe["focus"], "steps": recipe["steps"], "notes": recipe.get("notes", []), "environment": {"domain": env.domain, "hosts": env.names, "ips": env.ips, "start_utc": stamp(env.start)}, "background": background, "events": audit_events}
    dump(root / "metadata" / f"{scene_name}.json", metadata)
    return {"scene": scene_name, "key": recipe["key"], "title": recipe["title"], "records": len(index), "attack_records": len(positive_ids), "steps": len(steps), "tactics": sorted(ta), "injected_normal_records": sum(len(entry["physical_ids"]) for entry in audit_events if not entry["spec"].get("step")), "files": len(grouped), "background": background, "source_counts": source_counts}


def load_recipes():
    windows = json.loads((HERE / "synthetic_windows.json").read_text(encoding="utf-8"))
    linux = json.loads((HERE / "synthetic_linux.json").read_text(encoding="utf-8"))
    # Interleave platform families. Scene directory names disclose no attack kind.
    recipes = []
    for i in range(max(len(windows), len(linux))):
        for family in (windows, linux):
            if i < len(family):
                recipes.append(family[i])
    return recipes


def generate(data_root, output_root, seed=20261205, limit=200000, only=None):
    data_root, output_root = Path(data_root).resolve(), Path(output_root).resolve()
    if output_root.exists():
        raise ValueError(f"Output already exists; choose a new directory: {output_root}")
    if output_root == data_root or data_root in output_root.parents:
        raise ValueError("Synthetic output must be separate from original training data")
    recipes = load_recipes()
    scenes = [data_root / name for name in ("A1", "A2", "A3") if (data_root / name / "Label.json").is_file() and (data_root / name / "Label_Index.json").is_file()]
    if not scenes:
        raise ValueError(f"No labelled source scenes in {data_root}")
    output_root.mkdir(parents=True, exist_ok=False)
    rows = []
    # Group work by source to avoid holding all three large source sets in RAM.
    for source_number, source in enumerate(scenes):
        work = [(i + 1, recipe) for i, recipe in enumerate(recipes) if i % len(scenes) == source_number and (not only or f"S{i + 1:02d}" in only)]
        if not work:
            continue
        print(f"Loading {source.name} ...", flush=True)
        base = BaseScene(source)
        for number, recipe in work:
            name = f"S{number:02d}"
            row = build_scene(output_root, name, number, seed, recipe, base, limit)
            rows.append(row)
            print(f"{name}: records={row['records']:,} attack={row['attack_records']} steps={row['steps']} normal_controls={row['injected_normal_records']}", flush=True)
        del base
    rows.sort(key=lambda row: row["scene"])
    manifest = {"schema_version": 1, "seed": seed, "generator": "PyraPI semi-synthetic v1", "source_data_root": str(data_root), "background_policy": "Reuse original A negatives after removing the union of all positive labels; relabel hosts, addresses and timestamps consistently. Labels describe newly injected events only.", "independent_real_capture": False, "scenes": rows, "splits": {"development": [row["scene"] for row in rows if int(row["scene"][1:]) <= 8], "holdout": [row["scene"] for row in rows if int(row["scene"][1:]) > 8]}}
    manifest["generator_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    manifest["recipe_sha256"] = {
        name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
        for name in ("synthetic_windows.json", "synthetic_linux.json")
    }
    dump(output_root / "manifest.json", manifest)
    (output_root / "README.md").write_text(dataset_readme(manifest), encoding="utf-8")
    return manifest


def dataset_readme(manifest):
    rows = manifest["scenes"]
    unscaled = all(row.get("background", {}).get("recipe_time_scale", 1) == 1 for row in rows)
    timing_note = (
        "本批数据的时间窗口足够，配方无需压缩，小时级延迟保留。"
        if unscaled else
        "本批数据中部分配方已等比例收缩到观测窗口，绝对延迟会缩短。"
    )
    lines = ["# PyraPI 半合成回归集 v1", "", f"种子：`{manifest['seed']}`。共 {len(rows)} 场景、{sum(row['records'] for row in rows):,} 条记录、{sum(row['attack_records'] for row in rows)} 条攻击证据。", "", "## 使用", "", "- `scenes/`：与官方训练集相同的目录结构，每场景含 data、Label_Index.json、Label.json。可作为 run_baseline.py 的 --data-root。", "- `blind/`：只含 data 与 Label_Index.json，供 Agent 读取或只读挂载；绝不要把整个本目录挂给 Agent。", "- `metadata/`：攻击步骤说明、正常对照依据、逐逻辑事件到原始证据ID的对应，仅供离线审计。", "- `manifest.json`：规模、来源、种子、建议开发/留出划分。", "- `validation.json`（运行验证器后）：格式、索引、标签、盲测隔离及官方评分自检。", "", "Windows 下 blind 与 scenes 优先使用硬链接，节省空间。把两者视为只读；若要修改样本，生成到新目录。", "", "## 场景", "", "| 目录 | 内容（仅离线开发可见） | 记录 | 攻击记录 | 步骤 |", "|---|---|---:|---:|---:|"]
    for row in rows:
        lines.append(f"| {row['scene']} | {row['title']} | {row['records']:,} | {row['attack_records']} | {row['steps']} |")
    lines += [
        "", "## 标签依据与适用范围", "",
        "原始 A 榜数据始终只读。依据原始 Label.json，先移除 physical_id_set、所有TA证据及步骤证据的并集，再保留其余记录作为背景。主机名、域名、IP及时间整体一致映射；场景内按时间交错插入新事件，重新为全部物理位置生成ID。源标签/索引、生成器及配方的SHA256记录在manifest。", "",
        "攻击标签在运行 Agent 前由明确配方确定，不根据 Agent 的预测修正；每个恶意逻辑事件的所有渲染源都入 physical_id_set，包括明确编写的进程结束、模块和跨源记录。TA只标直接支持该行为的证据，未将整条链机械复制到全部战术。正常对照也使用相同渲染器，标签和解释不进入原始日志或索引。", "",
        "背景沿用 A 榜对正常/攻击的划分，并未逐条重新人工鉴定。不同新场景复用同一背景的变换版本，因此它们并非完全独立的新真实采集；攻击也是编写的遥测模拟，不能证明实际执行或等同官方/B榜分布。适合发现解析、关联、误报、步骤覆盖缺陷，不能将此集高分当作B榜成绩。", "",
        "建议先只用 development 场景修复通用问题，保留 holdout 场景做冻结后评估；不要按场景名、固定IP、命令名或配方分支给 Agent 写补丁。留出集仍与开发集共享背景来源，不是统计意义的独立测试集。纯正常场景单独汇报，避免其100分掩盖攻击场景退化。", "",
        "默认截取各源同时期的连续时间前缀，保留约20万条背景，避免随机丢弃单条事件破坏关联。" + timing_note + "使用较小的 --background-limit 时，必要时会将配方时间轴等比例收缩，比例记在manifest的recipe_time_scale。--full-background保留全部背景。", "",
        "官方评分器的满分检查仅证明标签和提交格式能够正确评分，不是Agent实测成绩；实际Agent回归需另行运行。", "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261205)
    parser.add_argument("--background-limit", type=int, default=200000)
    parser.add_argument("--full-background", action="store_true")
    parser.add_argument("--only", nargs="+", help="Neutral scene names, e.g. S01 S02")
    args = parser.parse_args(argv)
    if args.background_limit is not None and args.background_limit < 1:
        parser.error("--background-limit must be positive")
    manifest = generate(args.data_root, args.output_root, args.seed, None if args.full_background else args.background_limit, args.only)
    print(f"Completed: {args.output_root} ({len(manifest['scenes'])} scenes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
