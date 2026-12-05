#!/usr/bin/env python3
"""Check synthetic corpus provenance, counterexamples and obvious style shortcuts.

This is a limited offline dataset audit, NOT an estimate of Agent/B-board score.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


FAMILIES = {"ecar", "sysmon", "security", "zeek", "syslog", "web", "bash"}


def family(fp):
    name = Path(fp).name
    return ("sysmon" if name.endswith("sysmon.xml") else "security" if name.endswith("security.xml")
            else "ecar" if name == "ecar.json" else "bash" if name.endswith("bash_history")
            else "syslog" if name == "syslog.log" else "web" if name == "web_access.log" else "zeek")


def outside(address):
    if not address:
        return False
    try:
        return not (address.startswith(("10.", "172.16.", "192.168.")) or ipaddress.ip_address(address).is_loopback)
    except ValueError:
        return False


def event_features(event):
    text = " ".join(str(event.get(key, "")) for key in ("cmd", "path", "image", "uri"))
    return {
        "file_create": event["kind"] == "file" and event.get("action", "CREATE") == "CREATE",
        "temporary_or_hidden": bool(re.search(r'/var/tmp/|/tmp/|/\.[\w]|\\Temp\\|\\AppData\\|\\Cache\\', text, re.I)),
        "external_connection": event["kind"] == "network" and outside(event.get("dst")),
        "system_process": event["kind"] == "process" and str(event.get("image", "")).lower().startswith(("c:\\windows\\", "/usr/bin/", "/bin/")),
    }


def audit(root):
    root = Path(root)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    errors, warnings, rows = [], [], []
    if manifest.get("reused_a_records") != 0 or manifest.get("source_data_root") is not None:
        errors.append("Dataset is not declared independent of A log records")
    templates = defaultdict(set)
    file_hashes = defaultdict(set)
    all_features = {"attack": Counter(), "normal_control": Counter()}
    style_counts = {"attack": Counter(), "normal_control": Counter(), "background": Counter()}
    pure_normal = 0
    slow_existing_internal = []
    for entry in manifest["scenes"]:
        scene = entry["scene"]
        metadata = json.loads((root / "metadata" / f"{scene}.json").read_text(encoding="utf-8"))
        index = json.loads((root / "scenes" / scene / "Label_Index.json").read_text(encoding="utf-8"))
        events = metadata["events"]
        positives = [item["spec"] for item in events if item["spec"].get("step")]
        normals = [item["spec"] for item in events if not item["spec"].get("step")]
        split = "development" if scene in manifest["splits"]["development"] else "holdout"
        workload_ids = metadata["background"].get("workload_template_ids", [])
        templates[split].update(workload_ids)
        sources = Counter()
        for fp, count in entry["source_counts"].items():
            sources[family(fp)] += count
        if FAMILIES - sources.keys():
            errors.append(f"{scene}: missing families {sorted(FAMILIES - sources.keys())}")
        if len(normals) < 20:
            errors.append(f"{scene}: fewer than 20 normal logical counterexamples")
        if not workload_ids:
            errors.append(f"{scene}: missing background workload provenance")
        if metadata["background"].get("reused_a_records") != 0:
            errors.append(f"{scene}: A-record reuse")
        labels_by_location = {}
        for item in events:
            membership = "attack" if item["spec"].get("step") else "normal_control"
            for rid in item["physical_ids"]:
                loc = index[rid]
                labels_by_location[(loc["filepath"], loc["linenumber"])] = membership
            all_features[membership].update({key: int(value) for key, value in event_features(item["spec"]).items()})
        # Time precision was a deterministic v1 provenance leak. Compare all
        # three populations in actual output, not just Renderer source code.
        for path in (root / "scenes" / scene / "data").rglob("*"):
            if not path.is_file():
                continue
            fp = path.relative_to(root / "scenes" / scene).as_posix()
            h = hashlib.sha256()
            with path.open("rb") as handle:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    h.update(block)
            file_hashes[split].add(h.hexdigest())
            if path.suffix == ".xml":
                ordinal = 0
                with path.open(encoding="utf-8") as handle:
                    for line in handle:
                        match = re.search(r'SystemTime="[^".]+\.(\d+)Z"', line)
                        if match:
                            ordinal += 1
                            membership = labels_by_location.get((fp, ordinal), "background")
                            style_counts[membership][f"xml_fraction_digits_{len(match[1])}"] += 1
                            if len(match[1]) != 7:
                                errors.append(f"{scene}: XML time precision reveals inconsistent source style")
        normals_features = Counter()
        for event in normals:
            normals_features.update({key: int(value) for key, value in event_features(event).items()})
        for feature in ("file_create", "external_connection", "temporary_or_hidden"):
            if normals_features[feature] == 0:
                errors.append(f"{scene}: normal counterexamples lack {feature}")
        span = max((item["t"] for item in positives), default=0) - min((item["t"] for item in positives), default=0)
        creates = sum(event_features(event)["file_create"] for event in positives)
        external = sum(event_features(event)["external_connection"] for event in positives)
        # A DNS tunnel may reach an internal resolver yet carry data to an
        # external authoritative domain. Do not count it as internal-only.
        domain = metadata["environment"]["domain"].lower()
        external_dns = sum(item["kind"] == "dns" and not str(item.get("query", "")).lower().rstrip(".").endswith("." + domain) for item in positives)
        if positives and span >= 172800 and creates == 0 and external == 0 and external_dns == 0:
            slow_existing_internal.append(scene)
        if not positives:
            pure_normal += 1
        rows.append({"scene": scene, "families": dict(sources), "normal_logical_events": len(normals),
                     "attack_logical_events": len(positives), "attack_span_seconds": span,
                     "attack_file_creates": creates, "attack_external_connections": external,
                     "attack_external_dns_queries": external_dns,
                     "normal_counterexample_features": dict(normals_features),
                     "workload_template_ids": workload_ids})
    overlap = templates["development"] & templates["holdout"]
    if overlap:
        errors.append(f"Development/holdout background workload templates overlap: {sorted(overlap)}")
    if file_hashes["development"] & file_hashes["holdout"]:
        errors.append("Development/holdout contain identical complete raw log files")
    # Partial --only builds are allowed for smoke tests.
    if len(rows) == 12:
        if len(slow_existing_internal) < 4:
            errors.append("Fewer than four multi-day attack scenes without new files or external connections")
        if pure_normal != 1:
            errors.append("Expected exactly one separate all-normal scene")
    if not templates["holdout"]:
        warnings.append("No holdout scenes present in this selected build")
    warnings += [
        "Shared renderer/schema remains a limitation; file hash non-overlap does not establish statistical independence.",
        "Feature balance checks reject known shortcuts only; they do not certify all labels or realistic difficulty.",
        "No frozen-Agent evaluation and no estimate of B-board score is produced by this audit.",
    ]
    return {"ok": not errors, "scenes": rows, "errors": errors, "warnings": warnings,
            "reused_a_records": manifest.get("reused_a_records"),
            "style_features_by_population": {key: dict(value) for key, value in style_counts.items()},
            "logical_feature_counts": {key: dict(value) for key, value in all_features.items()},
            "slow_existing_internal_scenes": slow_existing_internal,
            "development_holdout_template_overlap": sorted(overlap),
            "scope": "Offline dataset audit, not Agent/B performance validation"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    result = audit(args.root)
    destination = args.output or args.root / "quality_audit.json"
    destination.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{'PASS' if result['ok'] else 'FAIL'}: {len(result['scenes'])} scenes; "
          f"{len(result['slow_existing_internal_scenes'])} multi-day existing/internal attack scenes")
    for error in result["errors"]:
        print(error)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
