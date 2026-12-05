#!/usr/bin/env python3
"""Independently validate synthetic contest scenes and their blind projections.

This tool reads labels only offline. It deliberately uses its own record parsers,
so a generator numbering bug cannot validate itself through a shared parser.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


_TA = re.compile(r"TA\d{4}\Z")
_BASH = re.compile(r"#\d+\Z")
_SYSLOG = re.compile(r"^<\d+>\d?\s+(\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+(?:\s+.*)?$")
_WEB = re.compile(r'^\S+ \S+ \S+ \[([^\]]+)\] "[^"]*" \d{3} (?:\d+|-)(?: "[^"]*" "[^"]*")?$')
_GOLD_KEYS = {"ta_physical_ids", "physical_id_set", "storyline_attack_steps"}


def _json(path):
    def unique_pairs(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key: {key}")
            out[key] = value
        return out
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


def _time(value):
    if isinstance(value, bool):
        raise ValueError("boolean timestamp")
    if isinstance(value, (int, float)):
        result = float(value)
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            raise ValueError("timestamp has no timezone")
        result = parsed.timestamp()
    if not math.isfinite(result) or result <= 0:
        raise ValueError("timestamp must be positive and finite")
    return result


def _int(value):
    try:
        return int(value, 16) if isinstance(value, str) and value.lower().startswith("0x") else int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _guid(value):
    return str(value).strip("{}").lower() if value else None


def _xml_record(node):
    fields = {}
    event = None
    timestamp = None
    computer = None
    for child in node.iter():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "TimeCreated":
            timestamp = child.attrib.get("SystemTime")
        elif tag == "EventID":
            event = child.text
        elif tag == "Computer":
            computer = child.text
        elif tag == "Data":
            fields[child.attrib.get("Name", "")] = (child.text or "").strip()
    if not event or not computer:
        raise ValueError("XML Event needs EventID and Computer")
    pid = fields.get("NewProcessId") if event == "4688" else fields.get("SourceProcessId", fields.get("ProcessId", fields.get("ProcessID")))
    return {"ts": _time(timestamp), "pid": _int(pid), "host": computer,
            "guid": fields.get("SourceProcessGuid", fields.get("SourceProcessGUID", fields.get("ProcessGuid"))),
            "ppid": _int(fields.get("ProcessId") if event == "4688" else fields.get("ParentProcessId")),
            "parent_guid": fields.get("ParentProcessGuid"),
            "user": fields.get("SourceUser", fields.get("User", fields.get("TargetUserName", fields.get("SubjectUserName")))),
            "logon_id": fields.get("TargetLogonId", fields.get("SubjectLogonId", fields.get("LogonId"))),
            "target_guid": fields.get("TargetProcessGUID", fields.get("TargetProcessGuid")),
            "target_pid": _int(fields.get("TargetProcessId")), "event": event}


def _line_record(path, raw):
    name = path.name.lower()
    if name.endswith(".json"):
        document = json.loads(raw)
        if not isinstance(document, dict):
            raise ValueError("JSONL record must be an object")
        if "object" in document or "action" in document:
            if not isinstance(document.get("object"), str) or not isinstance(document.get("action"), str):
                raise ValueError("eCAR record needs object and action")
            timestamp = _time(document.get("timestamp_ms")) / 1000
            props = document.get("properties", {})
            if not isinstance(props, dict):
                raise ValueError("eCAR properties must be an object")
            process_open = document["object"] == "PROCESS" and document["action"] == "OPEN"
            target_guid = document.get("objectID") if process_open else None
            if process_open and props.get("target_process_uuid") and _guid(props["target_process_uuid"]) != _guid(target_guid):
                raise ValueError("eCAR PROCESS/OPEN target UUID differs from objectID")
            return {"ts": timestamp, "pid": _int(document.get("pid")), "ppid": _int(document.get("ppid")),
                    "host": document.get("hostname"), "guid": document.get("objectID")
                    if document.get("object") == "PROCESS" and not process_open else document.get("actorID"),
                    "parent_guid": document.get("actorID") if document.get("object") == "PROCESS" and document.get("action") == "CREATE" else None,
                    "user": document.get("principal"), "logon_id": props.get("logon_id"),
                    "target_guid": target_guid, "target_pid": _int(props.get("target_pid")) if process_open else None,
                    "event": f"{document['object']}/{document['action']}"}
        return {"ts": _time(document.get("ts")), "pid": None, "event": path.stem,
                "uid": document.get("uid"), "fuid": document.get("fuid"),
                "cert_id": document.get("id") if path.stem == "x509" else None,
                "conn_uids": document.get("conn_uids", []),
                "cert_chain_fuids": document.get("cert_chain_fuids", []),
                "orig_fuids": document.get("orig_fuids", []), "resp_fuids": document.get("resp_fuids", []),
                "tuple": tuple(document.get(key) for key in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"))}
    if "syslog" in name:
        match = _SYSLOG.fullmatch(raw)
        if not match:
            raise ValueError("invalid RFC5424 syslog record")
        return {"ts": _time(match.group(1)), "pid": None, "event": "syslog"}
    if "access" in name:
        match = _WEB.fullmatch(raw)
        if not match:
            raise ValueError("invalid combined Web access record")
        timestamp = datetime.strptime(match.group(1), "%d/%b/%Y:%H:%M:%S %z").timestamp()
        return {"ts": _time(timestamp), "pid": None, "event": "web"}
    raise ValueError(f"unsupported data file: {path.name}")


def _records(path):
    """Yield official 1-based record ordinals and independently parsed fields."""
    if path.suffix.lower() == ".xml":
        number = 0
        # Clearing each event bounds memory even with large source XML files.
        for _, node in ET.iterparse(path, events=("end",)):
            if node.tag.rsplit("}", 1)[-1] == "Event":
                number += 1
                try:
                    yield number, _xml_record(node), None
                except (TypeError, ValueError, OverflowError) as exc:
                    yield number, None, str(exc)
                node.clear()
        return
    if path.name.endswith(".bash_history"):
        stamp = None
        commands = []
        number = 0
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.rstrip("\r\n")
                if _BASH.fullmatch(line):
                    if stamp is not None:
                        number += 1
                        if not commands:
                            yield number, None, "bash record has no command"
                        else:
                            yield number, {"ts": _time(int(stamp[1:])), "pid": None, "event": "bash"}, None
                    stamp, commands = line, []
                elif stamp is not None:
                    commands.append(line)
                elif line.strip():
                    raise ValueError("bash command before first #timestamp")
        if stamp is not None:
            number += 1
            if not commands:
                yield number, None, "bash record has no command"
            else:
                yield number, {"ts": _time(int(stamp[1:])), "pid": None, "event": "bash"}, None
        return
    with path.open(encoding="utf-8") as handle:
        for number, raw in enumerate(handle, 1):
            try:
                yield number, _line_record(path, raw.rstrip("\r\n")), None
            except (TypeError, ValueError, OverflowError) as exc:
                yield number, None, str(exc)


def _digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _id_list(value, where, errors, *, nonempty=False):
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() or item != item.strip() for item in value):
        errors.append(f"{where}: expected array of nonblank exact ID strings")
        return set()
    if len(set(value)) != len(value):
        errors.append(f"{where}: duplicate IDs")
    if nonempty and not value:
        errors.append(f"{where}: empty evidence")
    return set(value)


def _gold(document, index, errors):
    if not isinstance(document, dict) or set(document) != _GOLD_KEYS:
        errors.append("Label.json: expected exactly the three official fields")
        return set(), {}, {}
    ids = _id_list(document["physical_id_set"], "physical_id_set", errors)
    if ids - index.keys():
        errors.append(f"Label.json: {len(ids - index.keys())} unknown physical IDs")
    ta, steps = document["ta_physical_ids"], document["storyline_attack_steps"]
    if not isinstance(ta, dict) or not isinstance(steps, dict):
        errors.append("Label.json: tactics and steps must be objects")
        return ids, {}, {}
    if list(steps) != [f"S{i}" for i in range(1, len(steps) + 1)]:
        errors.append("Label.json: steps must be ordered and contiguous from S1")
    parsed_ta, parsed_steps = {}, {}
    for mapping, output, group in ((ta, parsed_ta, "ta"), (steps, parsed_steps, "step")):
        for key, values in mapping.items():
            if group == "ta" and not _TA.fullmatch(key):
                errors.append(f"Label.json: invalid tactic {key}")
            chosen = _id_list(values, f"{group}.{key}", errors, nonempty=True)
            if chosen - ids:
                errors.append(f"Label.json: {group}.{key} contains IDs outside physical_id_set")
            output[key] = chosen
    step_union = set().union(*parsed_steps.values()) if parsed_steps else set()
    if step_union != ids:
        errors.append("Label.json: attack steps do not cover exactly physical_id_set")
    return ids, parsed_ta, parsed_steps


def _scorer(path):
    name = "_synthetic_official_scorer_" + hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:12]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("cannot import official scorer")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    if not callable(getattr(module, "evaluate_files", None)):
        raise ValueError("official scorer has no evaluate_files")
    return module


def _score_checks(module, scene, gold, index, errors):
    scores = {}
    with tempfile.TemporaryDirectory(prefix="pyrapi-synthetic-validation-") as temporary:
        destination = Path(temporary) / "predict.json"

        def score(name, prediction):
            destination.write_text(json.dumps(prediction), encoding="utf-8")
            result = module.evaluate_files(scene / "Label.json", destination)
            if result.get("status") != "ok":
                errors.append(f"official scorer {name}: {result.get('status')}")
            scores[name] = float(result.get("score", -1))
            return result

        projection = {key: gold[key] for key in ("ta_physical_ids", "physical_id_set")}
        perfect = score("gold_projection", projection)
        if not math.isclose(scores["gold_projection"], 100, abs_tol=1e-8):
            errors.append("official scorer: gold projection does not score 100")
        empty = score("empty", {"ta_physical_ids": {}, "physical_id_set": []})
        expected_empty = 0 if gold["physical_id_set"] else 100
        if not math.isclose(scores["empty"], expected_empty, abs_tol=1e-8):
            errors.append(f"official scorer: empty prediction expected {expected_empty}")
        normal = next((rid for rid in index if rid not in set(gold["physical_id_set"])), None)
        if normal:
            result = score("add_normal", {"ta_physical_ids": projection["ta_physical_ids"],
                                          "physical_id_set": projection["physical_id_set"] + [normal]})
            if scores["add_normal"] >= scores["gold_projection"] or result.get("physical_id_set", {}).get("precision", 1) >= 1:
                errors.append("official scorer: normal ID did not lower precision and total score")
        if gold["storyline_attack_steps"]:
            step, evidence = next(iter(gold["storyline_attack_steps"].items()))
            removed = set(evidence)
            result = score("drop_step", {"ta_physical_ids": projection["ta_physical_ids"],
                                         "physical_id_set": [rid for rid in projection["physical_id_set"] if rid not in removed]})
            if scores["drop_step"] >= scores["gold_projection"] or result.get("storyline_attack_steps", {}).get("recall", 1) >= 1:
                errors.append(f"official scorer: deleting {step} did not lower step recall and total score")
    return scores


def _validate_scene(root, name, module):
    errors = []
    row = {"scene": name, "ok": False, "errors": errors}
    scene, blind = root / "scenes" / name, root / "blind" / name
    index, gold = _json(scene / "Label_Index.json"), _json(scene / "Label.json")
    metadata = _json(root / "metadata" / f"{name}.json")
    if not isinstance(index, dict):
        raise ValueError("Label_Index.json must be an object")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("events"), list):
        raise ValueError("metadata must contain events array")
    wanted = set()
    for event in metadata["events"]:
        if isinstance(event, dict) and isinstance(event.get("physical_ids"), list):
            wanted.update(rid for rid in event["physical_ids"] if isinstance(rid, str))
    by_file = defaultdict(dict)
    for rid, entry in index.items():
        if not isinstance(rid, str) or not rid.strip() or rid != rid.strip():
            errors.append("index contains invalid record ID")
        if not isinstance(entry, dict) or set(entry) != {"filepath", "linenumber"}:
            errors.append(f"index {rid}: expected exactly filepath and linenumber")
            continue
        filepath, number = entry["filepath"], entry["linenumber"]
        if not isinstance(filepath, str) or "\\" in filepath or not filepath.startswith("data/") or any(part in ("", ".", "..") for part in filepath.split("/")):
            errors.append(f"index {rid}: unsafe filepath")
            continue
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            errors.append(f"index {rid}: invalid record ordinal")
            continue
        if number in by_file[filepath]:
            errors.append(f"index: duplicate location {filepath}:{number}")
        by_file[filepath][number] = rid
    parsed = {}
    source_counts = Counter()
    time_min = math.inf
    time_max = -math.inf
    filepaths = {path.relative_to(scene).as_posix(): path for path in (scene / "data").rglob("*") if path.is_file()}
    for filepath in sorted(set(by_file) - filepaths.keys()):
        errors.append(f"indexed data file missing: {filepath}")
    parse_errors = 0
    for filepath, path in sorted(filepaths.items()):
        positions = by_file.get(filepath, {})
        count = 0
        try:
            for number, fields, error in _records(path):
                count += 1
                rid = positions.get(number)
                if rid is None:
                    if parse_errors < 30:
                        errors.append(f"unindexed record: {filepath}:{number}")
                    parse_errors += 1
                if error:
                    if parse_errors < 30:
                        errors.append(f"unparseable record {filepath}:{number}: {error}")
                    parse_errors += 1
                elif fields is not None:
                    time_min, time_max = min(time_min, fields["ts"]), max(time_max, fields["ts"])
                    if rid in wanted:
                        parsed[rid] = fields
        except (OSError, ValueError, ET.ParseError) as exc:
            errors.append(f"cannot parse {filepath}: {exc}")
        if set(positions) != set(range(1, count + 1)):
            errors.append(f"index/records not one-to-one: {filepath} ({len(positions)} indexed, {count} parsed)")
        source_counts[path.name] += count
    if parse_errors > 30:
        errors.append(f"{parse_errors} total record indexing/parse errors (details capped)")
    gold_ids, tactics, steps = _gold(gold, index, errors)
    event_ids = set()
    attack_event_ids = set()
    normal_event_ids = set()
    instances = defaultdict(set)
    process_starts = defaultdict(list)
    process_specs = defaultdict(list)
    event_fields = []
    environment = metadata.get("environment", {})
    start_ts = _time(environment["start_utc"]) if environment.get("start_utc") else None
    clock_offsets = environment.get("telemetry_policy", {}).get("clock_offsets_seconds", {})
    if any(not isinstance(value, (int, float)) or abs(value) > 120 for value in clock_offsets.values()):
        errors.append("metadata declares an invalid collector clock offset")
        clock_offsets = {}
    declared_skew = max(clock_offsets.values(), default=0) - min(clock_offsets.values(), default=0)
    for ordinal, event in enumerate(metadata["events"], 1):
        if not isinstance(event, dict) or not isinstance(event.get("spec"), dict):
            errors.append(f"metadata event {ordinal}: missing spec object")
            continue
        spec = event["spec"]
        ids = _id_list(event.get("physical_ids"), f"metadata event {ordinal}", errors, nonempty=True)
        if ids - index.keys():
            errors.append(f"metadata event {ordinal}: unknown physical IDs")
        if event_ids & ids:
            errors.append(f"metadata event {ordinal}: physical IDs reused by logical events")
        event_ids.update(ids)
        step, ta = spec.get("step"), spec.get("ta", [])
        if not isinstance(ta, list) or any(not isinstance(item, str) or not _TA.fullmatch(item) for item in ta):
            errors.append(f"metadata event {ordinal}: ta must be an array of tactic IDs")
            ta = []
        if step is not None:
            if not isinstance(step, str) or not re.fullmatch(r"S[1-9]\d*", step):
                errors.append(f"metadata event {ordinal}: invalid positive step")
            attack_event_ids.update(ids)
            if ids - gold_ids:
                errors.append(f"metadata event {ordinal}: attack evidence omitted from physical_id_set")
            if ids - steps.get(step, set()):
                errors.append(f"metadata event {ordinal}: attack evidence omitted from {step}")
            for tactic in ta:
                if ids - tactics.get(tactic, set()):
                    errors.append(f"metadata event {ordinal}: attack evidence omitted from {tactic}")
        else:
            normal_event_ids.update(ids)
            if ta:
                errors.append(f"metadata event {ordinal}: normal event has nonempty ta")
            if ids & gold_ids:
                errors.append(f"metadata event {ordinal}: normal evidence leaks into gold")
        fields = [parsed[rid] for rid in ids if rid in parsed]
        event_fields.append((ordinal, spec, fields))
        if fields and max(item["ts"] for item in fields) - min(item["ts"] for item in fields) > 1.1 + declared_skew:
            errors.append(f"metadata event {ordinal}: cross-source timestamps disagree")
        if start_ts is not None and isinstance(spec.get("t"), (int, float)):
            def expected_time(rid):
                fp = index[rid]["filepath"]
                source = ("sysmon" if fp.endswith("sysmon.xml") else "security" if fp.endswith("security.xml")
                          else "ecar" if fp.endswith("ecar.json") else "bash" if fp.endswith("bash_history")
                          else "syslog" if fp.endswith("syslog.log") else "web" if fp.endswith("web_access.log") else "zeek")
                return start_ts + spec["t"] + clock_offsets.get(source, 0)
            if any(abs(parsed[rid]["ts"] - expected_time(rid)) > 1.1 for rid in ids if rid in parsed):
                errors.append(f"metadata event {ordinal}: timestamps disagree with scene start and spec.t")
        if spec.get("kind") == "access":
            source_guids = {_guid(item["guid"]) for item in fields if item.get("guid")}
            target_guids = {_guid(item["target_guid"]) for item in fields if item.get("target_guid")}
            if len(source_guids) > 1:
                errors.append(f"metadata event {ordinal}: cross-source access source GUIDs disagree")
            if len(target_guids) > 1:
                errors.append(f"metadata event {ordinal}: cross-source access target GUIDs disagree")
            target_pid = _int(spec.get("target_pid"))
            if target_pid is not None and any(item.get("target_pid") not in (None, target_pid) for item in fields):
                errors.append(f"metadata event {ordinal}: target PID disagrees with spec")
        if spec.get("kind") == "network":
            connections = {item["uid"] for item in fields if item.get("event") == "conn" and item.get("uid")}
            file_ids = {item["fuid"] for item in fields if item.get("fuid")}
            certificates = {item["cert_id"] for item in fields if item.get("cert_id")}
            tuples = {item["tuple"] for item in fields if item.get("event") in ("conn", "http", "ssl") and item.get("uid")}
            if len(tuples) > 1:
                errors.append(f"metadata event {ordinal}: Zeek protocol five-tuples disagree")
            for item in fields:
                if item.get("event") in ("http", "ssl") and item.get("uid") not in connections:
                    errors.append(f"metadata event {ordinal}: Zeek protocol UID has no matching connection")
                if item.get("event") == "files" and set(item.get("conn_uids", [])) - connections:
                    errors.append(f"metadata event {ordinal}: Zeek files conn_uids do not resolve")
                if set(item.get("orig_fuids", []) + item.get("resp_fuids", [])) - file_ids:
                    errors.append(f"metadata event {ordinal}: HTTP file references do not resolve")
                certificate_refs = set(item.get("cert_chain_fuids", []))
                if certificate_refs - certificates or certificate_refs - file_ids:
                    errors.append(f"metadata event {ordinal}: TLS certificate references do not resolve")
        # Login Security events name the authentication process, not the user
        # session's child, so compare only events with an explicit process PID.
        if spec.get("pid") is not None:
            expected = _int(spec["pid"])
            if expected is not None and any(item.get("pid") not in (None, expected) for item in fields):
                errors.append(f"metadata event {ordinal}: process PID disagrees with spec")
        if spec.get("instance") and spec.get("kind") not in ("login", "logon", "session"):
            key = (str(spec.get("host", "")).lower(), str(spec["instance"]))
            instances[key].update(item["pid"] for item in fields if item.get("pid") is not None)
        if spec.get("kind") in ("process", "proc"):
            identities = {_guid(item.get("guid")) for item in fields if item.get("guid")}
            if len(identities) > 1:
                errors.append(f"metadata event {ordinal}: cross-source process GUIDs disagree")
            identity = next(iter(identities), None)
            key = (str(spec.get("host", "")).lower(), _int(spec.get("pid")))
            process_starts[key].append((spec.get("t", 0), spec.get("instance"), identity))
            process_specs[key].append((spec, fields))
    for values in process_starts.values():
        values.sort(key=lambda item: item[0])
        known = [item[2] for item in values if item[2]]
        if len(known) != len(set(known)):
            errors.append("metadata: distinct process creations reuse a GUID")
    process_kinds = {"process", "proc", "end", "file", "module", "registry", "network", "dns", "access"}
    for ordinal, spec, fields in event_fields:
        if spec.get("kind") not in process_kinds:
            continue
        key = (str(spec.get("host", "")).lower(), _int(spec.get("pid")))
        candidates = [item for item in process_starts.get(key, []) if item[0] <= spec.get("t", 0)]
        if spec.get("instance"):
            candidates = [item for item in candidates if item[1] == spec["instance"]]
        identity = candidates[-1][2] if candidates else None
        if identity and any(item.get("guid") and _guid(item["guid"]) != identity for item in fields):
            errors.append(f"metadata event {ordinal}: process GUID differs from its creation instance")
        origins = [(origin, evidence) for origin, evidence in process_specs.get(key, []) if origin.get("t", 0) <= spec.get("t", 0)]
        if spec.get("instance"):
            origins = [(origin, evidence) for origin, evidence in origins if origin.get("instance") == spec["instance"]]
        origin, origin_fields = max(origins, key=lambda item: item[0].get("t", 0)) if origins else ({}, [])
        expected_user = spec.get("user", origin.get("user"))
        if expected_user and any(item.get("user") and str(item["user"]).rsplit("\\", 1)[-1].lower() != str(expected_user).rsplit("\\", 1)[-1].lower() for item in fields):
            errors.append(f"metadata event {ordinal}: user disagrees with process identity")
        expected_logon = spec.get("logon_id")
        if expected_logon is None and origin_fields:
            expected_logon = next((item["logon_id"] for item in origin_fields if item.get("logon_id")), None)
        if expected_logon is not None and any(item.get("logon_id") and str(item["logon_id"]).lower() != str(expected_logon).lower() for item in fields):
            errors.append(f"metadata event {ordinal}: logon session differs from process creation")
        if spec.get("kind") == "access" and spec.get("target_pid") is not None:
            targets = [item for item in process_starts.get((key[0], _int(spec["target_pid"])), []) if item[0] <= spec.get("t", 0)]
            if targets and targets[-1][2] and any(item.get("target_guid") and _guid(item["target_guid"]) != targets[-1][2] for item in fields):
                errors.append(f"metadata event {ordinal}: target GUID differs from target process creation")
        if spec.get("kind") in ("process", "proc") and spec.get("ppid") is not None:
            expected_parent = _int(spec["ppid"])
            if any(item.get("ppid") not in (None, expected_parent) for item in fields):
                errors.append(f"metadata event {ordinal}: parent PID differs across sources")
            parents = [item for item in process_starts.get((key[0], expected_parent), []) if item[0] <= spec.get("t", 0)]
            if parents and parents[-1][2] and any(item.get("parent_guid") and _guid(item["parent_guid"]) != parents[-1][2] for item in fields):
                errors.append(f"metadata event {ordinal}: parent GUID differs from parent creation instance")
    if attack_event_ids != gold_ids:
        errors.append("metadata attack events do not cover exactly the gold physical IDs")
    for key, pids in instances.items():
        if len(pids) > 1:
            errors.append(f"metadata process instance {key}: inconsistent PIDs {sorted(pids)}")
    if not blind.is_dir():
        errors.append("blind scene missing")
    else:
        if {child.name for child in blind.iterdir()} != {"data", "Label_Index.json"}:
            errors.append("blind scene must contain only data/ and Label_Index.json")
        if (blind / "Label_Index.json").is_file() and _digest(scene / "Label_Index.json") != _digest(blind / "Label_Index.json"):
            errors.append("blind index differs byte-for-byte from labeled scene")
        blind_files = {path.relative_to(blind).as_posix(): path for path in (blind / "data").rglob("*") if path.is_file()}
        if filepaths.keys() != blind_files.keys():
            errors.append("blind and labeled data file inventories differ")
        for filepath in filepaths.keys() & blind_files.keys():
            if _digest(filepaths[filepath]) != _digest(blind_files[filepath]):
                errors.append(f"blind data differs byte-for-byte: {filepath}")
        for filepath in blind_files:
            if PurePosixPath(filepath).name.lower() in ("label.json", "label_index.json", "metadata.json", "manifest.json") or PurePosixPath(filepath).suffix.lower() in (".md", ".py", ".toml"):
                errors.append(f"blind data contains non-log or label material: {filepath}")
    if module is not None and isinstance(gold, dict) and set(gold) == _GOLD_KEYS:
        try:
            row["scoring"] = _score_checks(module, scene, gold, index, errors)
        except Exception as exc:
            errors.append(f"official scoring checks failed: {exc}")
    row.update(ok=not errors, records=len(index), attack_records=len(gold_ids),
               normal_records=len(index) - len(gold_ids), logical_events=len(metadata["events"]),
               sources=dict(sorted(source_counts.items())), tactics=len(tactics), steps=len(steps),
               time_range=[time_min, time_max] if math.isfinite(time_min) else None,
               blind_hashes_verified=len(filepaths), index_sha256=_digest(scene / "Label_Index.json"))
    return row


def validate_dataset(root, scorer_path=None):
    root = Path(root).resolve()
    report = {"ok": False, "root": str(root), "scenes": [], "errors": []}
    try:
        manifest = _json(root / "manifest.json")
        entries = manifest.get("scenes") if isinstance(manifest, dict) else None
        if not isinstance(entries, list) or not entries:
            raise ValueError("manifest must contain a nonempty scenes array")
        names = [entry.get("scene") for entry in entries if isinstance(entry, dict)]
        if len(names) != len(entries) or any(not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\\" in name for name in names):
            raise ValueError("manifest contains invalid scene names")
        if len(set(names)) != len(names):
            raise ValueError("manifest contains duplicate scene names")
        module = _scorer(Path(scorer_path)) if scorer_path else None
        if scorer_path:
            report["scorer_sha256"] = _digest(Path(scorer_path))
        for tree in ("scenes", "blind"):
            children = list((root / tree).iterdir())
            actual = {path.name for path in children if path.is_dir()}
            if actual != set(names):
                report["errors"].append(f"{tree} directories do not match manifest")
            if tree == "blind" and any(not path.is_dir() for path in children):
                report["errors"].append("blind root must contain scene directories only")
        for name in names:
            try:
                row = _validate_scene(root, name, module)
            except Exception as exc:
                row = {"scene": name, "ok": False, "errors": [f"validation failed: {type(exc).__name__}: {exc}"]}
            report["scenes"].append(row)
            report["errors"].extend(f"{name}: {error}" for error in row["errors"])
    except Exception as exc:
        report["errors"].append(f"dataset validation failed: {type(exc).__name__}: {exc}")
    report["ok"] = not report["errors"]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--scorer", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.output:
        destination = args.output.resolve()
        if destination == (args.root / "manifest.json").resolve():
            parser.error("validation report cannot overwrite manifest.json")
        for subtree in ("scenes", "blind", "metadata"):
            if destination.is_relative_to((args.root / subtree).resolve()):
                parser.error("validation report must be outside scenes/, blind/ and metadata/")
    report = validate_dataset(args.root, args.scorer)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{'PASS' if report['ok'] else 'FAIL'}: {len(report['scenes'])} scenes, "
          f"{sum(row.get('records', 0) for row in report['scenes']):,} records")
    for error in report["errors"][:40]:
        print(error)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
