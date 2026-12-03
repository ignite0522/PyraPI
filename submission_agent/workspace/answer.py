#!/usr/bin/env python3
"""Build a checked answer from PI-selected IDs and normalized-record rules.

python3 answer.py <scene> work/answer.manifest.json [--dry-run]

Manifest paths are relative to the workspace, not the manifest directory:
{
  "base": "answers/<scene>.json",
  "add": [
    {"ids": ["pr-example"]},
    {"ids_file": "work/selected.ids"},
    {"hits": "completion", "rule": "work/rules/keep.py"}
  ],
  "remove": [{"ids": ["pr-rejected"]}],
  "ta_physical_ids": {"TA0002": ["pr-best", "pr-next"]},
  "expect_total": 42
}

All fields are optional. No base means start empty; omitted tactics inherit
the base. A supplied tactic map replaces it completely, preserving ID order.
Sources have exactly one of ids/ids_file/hits and an optional Python rule
defining match(fp, raw, f). Hits require a rule. Records always reload through
Label_Index.json; hit previews and physical text line numbers are never used.
"""

import argparse
from collections import Counter
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import logkit


TA_RE = re.compile(r"TA\d{4}\Z")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
MANIFEST_KEYS = {"base", "add", "remove", "ta_physical_ids", "expect_total"}
MAX_IDS = 400


def _unique(ids):
    return list(dict.fromkeys(ids))


def _ids(value, context):
    if not isinstance(value, list) or any(
        not isinstance(rid, str) or not rid or rid != rid.strip() for rid in value
    ):
        raise ValueError(f"{context}: expected a list of non-empty, unpadded ID strings")
    return value


def _path(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("paths must be non-empty strings")
    path = Path(value)
    return path if path.is_absolute() else logkit.WS / path


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_json_object)


def _tactics(value, context):
    if not isinstance(value, dict):
        raise ValueError(f"{context}: expected an object")
    result = {}
    duplicates = {}
    for tactic, ids in value.items():
        if not isinstance(tactic, str) or not TA_RE.fullmatch(tactic):
            raise ValueError(f"{context}: invalid tactic key {tactic!r}")
        original = _ids(ids, f"{context}.{tactic}")
        if not original:
            raise ValueError(f"{context}.{tactic}: omit the tactic instead of using an empty list")
        result[tactic] = _unique(original)
        if len(original) != len(result[tactic]):
            duplicates[tactic] = len(original) - len(result[tactic])
    return result, duplicates


def _answer_document(value, context):
    if not isinstance(value, dict) or set(value) != {"physical_id_set", "ta_physical_ids"}:
        raise ValueError(f"{context}: expected exactly physical_id_set and ta_physical_ids")
    ids = _ids(value["physical_id_set"], f"{context}.physical_id_set")
    tactics, duplicate_tactics = _tactics(value["ta_physical_ids"], f"{context}.ta_physical_ids")
    return {
        "physical_id_set": _unique(ids), "ta_physical_ids": tactics,
    }, {
        "physical_id_set": len(ids) - len(set(ids)), "ta_physical_ids": duplicate_tactics,
    }


def load_records(scene, ids):
    """Return canonical {id, fp, n, raw, f} records in first-ID order, or fail."""
    ids = _unique(_ids(ids, "record IDs"))
    index = logkit.index(scene)
    unknown = [rid for rid in ids if rid not in index]
    if unknown:
        raise ValueError(f"{len(unknown)} unknown IDs in scene {scene}: {unknown[:6]}")
    for rid in ids:
        entry = index[rid]
        if not isinstance(entry, dict) or not isinstance(entry.get("filepath"), str):
            raise ValueError(f"{rid}: malformed index entry")
        number = entry.get("linenumber")
        try:
            valid = not isinstance(number, bool) and int(number) > 0 and str(int(number)) == str(number)
        except (TypeError, ValueError, OverflowError):
            valid = False
        if not valid:
            raise ValueError(f"{rid}: invalid logical record number {number!r}")
    raw_records = logkit.records_by_id(scene, ids)
    missing = [rid for rid in ids if rid not in raw_records]
    if missing:
        raise ValueError(f"{len(missing)} indexed records missing from source data: {missing[:6]}")
    result = []
    for rid in ids:
        fp, raw = index[rid]["filepath"], raw_records[rid]
        result.append({
            "id": rid, "fp": fp, "n": int(index[rid]["linenumber"]),
            "raw": raw, "f": logkit.fields(fp, raw),
        })
    return result


def _select(records, selector, context):
    selected = []
    for record in records:
        try:
            keep = selector(record["fp"], record["raw"], copy.deepcopy(record["f"]))
            if keep is not None and not isinstance(keep, (bool, str)):
                raise ValueError("match must return a bool, label string, or None")
        except Exception as exc:
            raise ValueError(f"{context}: match failed for {record['id']}: {exc}") from exc
        if keep:
            selected.append(record["id"])
    return selected


def select_ids(scene, ids, selector):
    """Apply a PI selector to validated canonical records, preserving ID order."""
    if not callable(selector):
        raise ValueError("selector must be callable as match(fp, raw, f)")
    return _select(load_records(scene, ids), selector, "selector")


def _rule(path):
    spec = importlib.util.spec_from_file_location("answer_selection_rule", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"{path}: cannot load Python rule")
    module = importlib.util.module_from_spec(spec)
    try:
        # PI can rewrite a same-size rule within one timestamp tick.
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    except Exception as exc:
        raise ValueError(f"{path}: rule import failed: {exc}") from exc
    selector = getattr(module, "match", None)
    if not callable(selector):
        raise ValueError(f"{path}: define match(fp, raw, f)")
    return selector


def _source(source, context):
    if not isinstance(source, dict) or set(source) - {"ids", "ids_file", "hits", "rule"}:
        raise ValueError(f"{context}: source keys are ids/ids_file/hits and optional rule")
    kinds = set(source) & {"ids", "ids_file", "hits"}
    if len(kinds) != 1:
        raise ValueError(f"{context}: use exactly one of ids, ids_file, or hits")
    kind = next(iter(kinds))
    protected = []
    if kind == "ids":
        ids = _ids(source[kind], context)
    elif kind == "ids_file":
        path = _path(source[kind])
        protected.append(path)
        ids = _ids(path.read_text(encoding="utf-8").splitlines(), str(path))
    else:
        name = source[kind]
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise ValueError(f"{context}: hits must be a filename stem, not a path")
        if "rule" not in source:
            raise ValueError(f"{context}: hits require a PI rule; do not merge candidates automatically")
        path = logkit.WS / "work" / "hits" / (name + ".jsonl")
        protected.append(path)
        ids = []
        with path.open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, 1):
                hit = json.loads(line, object_pairs_hook=_json_object)
                if not isinstance(hit, dict) or "id" not in hit:
                    raise ValueError(f"{path}:{number}: hit has no ID")
                ids.extend(_ids([hit["id"]], f"{path}:{number}"))
    selector_path = _path(source["rule"]) if "rule" in source else None
    if selector_path is not None:
        protected.append(selector_path)
    return {
        "ids": _unique(ids), "duplicates": len(ids) - len(set(ids)),
        "kind": kind, "context": context, "rule_path": selector_path,
        "protected_paths": protected,
    }


def build_answer(scene, manifest):
    """Return (answer, audit) without writing; all manifest paths use logkit.WS."""
    if not isinstance(manifest, dict) or set(manifest) - MANIFEST_KEYS:
        raise ValueError(f"manifest keys must be among {sorted(MANIFEST_KEYS)}")
    base = {"physical_id_set": [], "ta_physical_ids": {}}
    base_duplicates = {"physical_id_set": 0, "ta_physical_ids": {}}
    base_path = _path(manifest["base"]) if "base" in manifest else None
    if base_path is not None:
        base, base_duplicates = _answer_document(_read_json(base_path), "base")
    tactics, tactic_duplicates = _tactics(
        manifest.get("ta_physical_ids", base["ta_physical_ids"]), "ta_physical_ids",
    )
    sources = {}
    for operation in ("add", "remove"):
        entries = manifest.get(operation, [])
        if not isinstance(entries, list):
            raise ValueError(f"{operation}: expected a list of ID sources")
        sources[operation] = [_source(source, f"{operation}[{i}]") for i, source in enumerate(entries)]
    all_sources = sources["add"] + sources["remove"]
    requested = list(base["physical_id_set"])
    for values in base["ta_physical_ids"].values():
        requested.extend(values)
    for values in tactics.values():
        requested.extend(values)
    for source in all_sources:
        requested.extend(source["ids"])
    records = {record["id"]: record for record in load_records(scene, requested)}
    selected = {"add": [], "remove": []}
    source_reports = []
    for operation, entries in sources.items():
        for source in entries:
            ids = source["ids"]
            path = source["rule_path"]
            if path is not None:
                ids = _select([records[rid] for rid in ids], _rule(path), str(path))
            selected[operation].extend(ids)
            selected_set = set(ids)
            source_reports.append({
                "source": source["context"], "kind": source["kind"],
                "input_count": len(source["ids"]), "selected_count": len(ids),
                "selected_ids": ids,
                "filtered_out_ids": [rid for rid in source["ids"] if rid not in selected_set],
                "duplicate_occurrences": source["duplicates"],
                "rule": str(path) if path is not None else None,
            })
    additions, removals = set(selected["add"]), set(selected["remove"])
    overlap = additions & removals
    if overlap:
        raise ValueError(f"IDs requested in both add and remove: {sorted(overlap)[:6]}")
    previous = set(base["physical_id_set"])
    absent = removals - previous
    if absent:
        raise ValueError(f"remove IDs not present in base: {sorted(absent)[:6]}")
    ids = [rid for rid in _unique(base["physical_id_set"] + selected["add"]) if rid not in removals]
    if len(ids) > MAX_IDS:
        raise ValueError(
            f"final answer has {len(ids)} distinct physical IDs; the runner limit is {MAX_IDS}. "
            "Explicitly refine the selection; IDs will not be truncated"
        )
    final = set(ids)
    for tactic, evidence in tactics.items():
        if len(evidence) > 3:
            raise ValueError(f"{tactic}: {len(evidence)} unique candidates; explicitly choose at most 3 in order")
        outside = set(evidence) - final
        if outside:
            raise ValueError(
                f"{tactic}: IDs absent from final physical_id_set: {sorted(outside)[:6]}; "
                "this helper requires inclusion and never adds tactical IDs automatically"
            )
    if "expect_total" in manifest:
        expected = manifest["expect_total"]
        if type(expected) is not int or expected < 0:
            raise ValueError("expect_total must be a non-negative integer")
        if expected != len(ids):
            raise ValueError(f"expect_total={expected}, but final distinct physical count is {len(ids)}")
    document = {"physical_id_set": ids, "ta_physical_ids": tactics}
    audit = {
        "scene": scene, "validated": True,
        "base": str(base_path) if base_path is not None else None,
        "base_count": len(previous), "final_count": len(ids),
        "added_ids": [rid for rid in ids if rid not in previous],
        "removed_ids": [rid for rid in base["physical_id_set"] if rid not in final],
        "tactics_before": base["ta_physical_ids"], "tactics_after": tactics,
        "duplicate_occurrences": {
            "base": base_duplicates, "tactics": tactic_duplicates,
            "add_sources_overlap": len(selected["add"]) - len(additions),
            "remove_sources_overlap": len(selected["remove"]) - len(removals),
        },
        "sources": source_reports,
        "by_source": dict(sorted(Counter(records[rid]["f"].get("src", "other") for rid in ids).items())),
        "warnings": ["Empty answer: the current runner may not publish an empty result."] if not ids else [],
        "protected_inputs": [str(path) for source in all_sources for path in source["protected_paths"]],
    }
    return document, audit


def _encoded(value):
    return (json.dumps(value, ensure_ascii=True, indent=2) + "\n").encode("utf-8")


def _same_file(left, right):
    return left.resolve() == right.resolve() or (
        left.exists() and right.exists() and left.samefile(right)
    )


def _check_output_path(path):
    roots = [(logkit.WS / folder).resolve() for folder in ("answers", "work")]
    resolved = path.resolve()
    if path.suffix != ".json" or not any(resolved.is_relative_to(root) for root in roots):
        raise ValueError("answer output must be a .json file inside workspace answers/ or work/")
    if not resolved.is_relative_to(logkit.WS.resolve()):
        raise ValueError("answer output cannot escape the workspace through a symlink")


def _atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scene")
    parser.add_argument("manifest")
    parser.add_argument("--out")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest_path = _path(args.manifest)
        output = _path(args.out) if args.out else logkit.WS / "answers" / (args.scene + ".json")
        report_path = logkit.WS / "work" / "answer.report.json"
        _check_output_path(output)
        _check_output_path(report_path)
        manifest = _read_json(manifest_path)
        document, report = build_answer(args.scene, manifest)
        protected = [manifest_path, *map(Path, report.pop("protected_inputs"))]
        protected.extend(
            logkit.SCENES_DIR / args.scene / filepath
            for filepath in {entry["filepath"] for entry in logkit.index(args.scene).values()}
        )
        protected.append(logkit.SCENES_DIR / args.scene / "Label_Index.json")
        for path in protected:
            if _same_file(output, path) or _same_file(report_path, path):
                raise ValueError(f"output/report would overwrite input {path}")
        if _same_file(output, report_path):
            raise ValueError("answer output and audit report must be different files")
        if report["base"] and _same_file(report_path, Path(report["base"])):
            raise ValueError("audit report must not overwrite the base answer")
        old_ids, old_tactics = [], {}
        comparison_available = True
        if output.exists():
            try:
                old, _ = _answer_document(_read_json(output), "existing output")
                old_ids, old_tactics = old["physical_id_set"], old["ta_physical_ids"]
            except (ValueError, TypeError) as exc:
                comparison_available = False
                report["warnings"].append(
                    "Existing output is invalid; rebuilding from the explicit manifest. "
                    f"Previous-output delta is unavailable: {str(exc)[:180]}"
                )
        old_set, new_set = set(old_ids), set(document["physical_id_set"])
        data = _encoded(document)
        report.update({
            "operation": "dry_run" if args.dry_run else "publish",
            "output": str(output), "report": str(report_path),
            "output_sha256": hashlib.sha256(data).hexdigest(),
            "publication_delta": {
                "comparison_available": comparison_available,
                "added_ids": [rid for rid in document["physical_id_set"] if rid not in old_set] if comparison_available else None,
                "removed_ids": [rid for rid in old_ids if rid not in new_set] if comparison_available else None,
                "tactics_before": old_tactics if comparison_available else None,
                "tactics_after": document["ta_physical_ids"],
            },
            "note": "Validated candidate audit written before publication; the output hash confirms publication.",
        })
        _atomic_write(report_path, _encoded(report))
        if not args.dry_run:
            _atomic_write(output, data)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"answer: {exc}; no answer was published", file=sys.stderr)
        return 2
    summary = {
        "status": "dry_run" if args.dry_run else "published",
        "output": str(output), "report": str(report_path),
        "final_count": report["final_count"],
        "added_count": len(report["added_ids"]), "removed_count": len(report["removed_ids"]),
        "tactics": document["ta_physical_ids"], "warnings": report["warnings"],
    }
    print(json.dumps(summary, ensure_ascii=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
