#!/usr/bin/env python3
"""Evaluate a local run with the external official scorer.

Labels are read only by this offline tool, never by the submission agent.
The JSON report must live outside both the answer and data directories.

Example:
    python3 scripts/evaluate_run.py --data-root ../train \
        --answer-root /tmp/pyrapi-answers --scorer /path/to/score_predictions_v2.py \
        --output /tmp/pyrapi-reports/baseline.json
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


EMPTY_PREDICTION = {"ta_physical_ids": {}, "physical_id_set": []}
ZEEK_FILES = {
    "conn", "dhcp", "dns", "files", "http", "ocsp", "pe", "smtp", "ssl", "x509",
}


def load_scorer(path: Path):
    """Import the supplied official scorer without installing a dependency."""
    path = path.resolve()
    name = "_pyrapi_official_scorer_" + hashlib.sha256(str(path).encode()).hexdigest()[:12]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Cannot import scorer: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(name, None)
        raise
    finally:
        sys.dont_write_bytecode = previous
    for function in ("evaluate_files", "parse_gold_labels", "parse_prediction"):
        if not callable(getattr(module, function, None)):
            raise ValueError(f"Scorer is missing required function: {function}")
    return module


def log_source(filepath: str) -> str:
    """Use index paths to group records without reading their log contents."""
    path = Path(filepath)
    name = path.name.lower()
    if name == "ecar.json":
        return "ecar"
    if name == "windows_event_security.xml":
        return "security"
    if name == "windows_event_sysmon.xml":
        return "sysmon"
    if name.endswith(".bash_history"):
        return "bash"
    if name == "syslog.log":
        return "syslog"
    if name == "web_access.log":
        return "web"
    if path.suffix.lower() == ".json" and path.stem.lower() in ZEEK_FILES:
        return "zeek:" + path.stem.lower()
    return name or "unknown"


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def scene_diagnostics(scene: Path, prediction_path: Path, scorer, usable: bool) -> dict:
    gold = scorer.parse_gold_labels(_read_json(scene / "Label.json"))
    prediction = scorer.parse_prediction(
        _read_json(prediction_path) if usable else EMPTY_PREDICTION
    )
    index = _read_json(scene / "Label_Index.json")
    if not isinstance(index, dict):
        raise ValueError("Label_Index.json must contain an object")

    def source(record_id):
        location = index.get(record_id)
        if not isinstance(location, dict) or not isinstance(location.get("filepath"), str):
            return "unknown"
        return log_source(location["filepath"])

    actual, submitted = gold.physical_ids, prediction.physical_ids
    true_positives = actual & submitted
    false_positives = submitted - actual
    false_negatives = actual - submitted
    sources = {}
    for name in sorted({source(i) for i in actual | submitted}):
        sources[name] = {"gold": 0, "submitted": 0, "tp": 0, "fp": 0, "fn": 0}
    for key, ids in (
        ("gold", actual), ("submitted", submitted), ("tp", true_positives),
        ("fp", false_positives), ("fn", false_negatives),
    ):
        for record_id in ids:
            sources[source(record_id)][key] += 1
    for counts in sources.values():
        counts["precision"] = (
            counts["tp"] / counts["submitted"] if counts["submitted"] else None
        )
        counts["recall"] = counts["tp"] / counts["gold"] if counts["gold"] else None
    missing_steps = [
        {
            "step": name,
            "evidence_ids": sorted(ids),
            "sources": dict(sorted(Counter(source(i) for i in ids).items())),
        }
        for name, ids in gold.storyline_attack_steps
        if not ids.intersection(submitted)
    ]
    missed_tactics = [
        tactic for tactic, ids in gold.ta_physical_ids.items()
        if not ids.intersection(prediction.ta_physical_ids.get(tactic, ()))
    ]
    return {
        "basis": "scored_prediction" if usable else "empty_for_missing_or_invalid",
        "missing_steps": missing_steps,
        "missed_tactics": missed_tactics,
        "sources": sources,
        "false_positive_ids": sorted(false_positives),
        "false_negative_ids": sorted(false_negatives),
        "unknown_prediction_ids": sorted(submitted - index.keys()),
        "unknown_gold_ids": sorted(actual - index.keys()),
    }


def evaluate_run(data_root: Path, answer_root: Path, scorer) -> dict:
    data_root, answer_root = data_root.resolve(), answer_root.resolve()
    if not data_root.is_dir():
        raise ValueError(f"Data root is not a directory: {data_root}")
    scenes = sorted(
        path for path in data_root.iterdir()
        if path.is_dir()
        and ((path / "Label_Index.json").is_file() or (path / "Label.json").is_file())
    )
    if not scenes:
        raise ValueError(f"No training scenes found in {data_root}")

    rows = []
    for scene in scenes:
        prediction_path = answer_root / scene.name / "predict.json"
        try:
            result = scorer.evaluate_files(scene / "Label.json", prediction_path)
        except Exception as exc:
            result = {"status": "system_error", "score": 0.0, "logs": str(exc)}
        scoring_status = result.get("status")
        if scoring_status == "ok":
            status = "ok"
        elif scoring_status == "submission_error":
            status = "invalid" if prediction_path.exists() else "missing"
        else:
            status = "error"
        row = {
            **result,
            "scene": scene.name,
            "status": status,
            "scoring_status": scoring_status,
            "score": float(result["score"]) if status == "ok" else 0.0,
            "prediction_path": str(prediction_path),
        }
        if status != "error":
            try:
                row["diagnostics"] = scene_diagnostics(
                    scene, prediction_path, scorer, usable=status == "ok"
                )
            except Exception as exc:
                row["diagnostics_error"] = str(exc)
        rows.append(row)

    names = {scene.name for scene in scenes}
    unmatched = sorted(
        path.parent.name for path in answer_root.glob("*/predict.json")
        if path.parent.name not in names
    )
    statuses = Counter(row["status"] for row in rows)
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "data_root": str(data_root),
        "answer_root": str(answer_root),
        "summary": {
            "scene_count": len(rows),
            "status_counts": {key: statuses[key] for key in ("ok", "missing", "invalid", "error")},
            "mean_score": math.fsum(row["score"] for row in rows) / len(rows),
            "diagnostics_errors": sum("diagnostics_error" in row for row in rows),
            "done_exists": (answer_root / "done.txt").is_file(),
            "unmatched_answer_scenes": unmatched,
        },
        "scenes": rows,
    }


def format_table(report: dict) -> str:
    headers = ["Scene", "Status", "Score", "TA F1", "ID P", "ID R", "Steps"]
    rows = []
    for row in report["scenes"]:
        ta = row.get("ta_stage", {})
        ids = row.get("physical_id_set", {})
        steps = row.get("storyline_attack_steps", {})

        def ratio(values, key):
            return f"{values[key]:.3f}" if key in values else "-"

        coverage = (
            f"{steps['hit_steps']}/{steps['total_steps']}" if "hit_steps" in steps else "-"
        )
        rows.append([
            row["scene"], row["status"], f"{row['score']:.3f}",
            ratio(ta, "f1"), ratio(ids, "precision"), ratio(ids, "recall"), coverage,
        ])
    widths = [max(len(str(values[i])) for values in [headers] + rows) for i in range(len(headers))]

    def line(values):
        return "  ".join(str(value).ljust(width) for value, width in zip(values, widths))

    summary = report["summary"]
    lines = [line(headers), line(["-" * width for width in widths])]
    lines.extend(line(row) for row in rows)
    lines.append(f"Mean: {summary['mean_score']:.3f} / 100 ({summary['scene_count']} scenes)")
    for row in report["scenes"]:
        diagnostics = row.get("diagnostics", {})
        missing = diagnostics.get("missing_steps", [])
        if missing:
            lines.append(f"{row['scene']} missing steps: " + ", ".join(item["step"] for item in missing))
        source_errors = [
            f"{name}={counts['fp']}/{counts['fn']}"
            for name, counts in diagnostics.get("sources", {}).items()
            if counts["fp"] or counts["fn"]
        ]
        if source_errors:
            lines.append(f"{row['scene']} source errors (FP/FN): " + ", ".join(source_errors))
        if row["status"] != "ok":
            lines.append(f"{row['scene']}: {row.get('logs', '').replace(chr(10), ' ')}")
        if "diagnostics_error" in row:
            lines.append(f"{row['scene']} diagnostics error: {row['diagnostics_error']}")
    if summary["unmatched_answer_scenes"]:
        lines.append("Unmatched answer scenes: " + ", ".join(summary["unmatched_answer_scenes"]))
    return "\n".join(lines)


def validate_output_path(output: Path, data_root: Path, answer_root: Path, scorer: Path) -> Path:
    output = output.resolve()
    for label, root in (("answer", answer_root), ("data", data_root)):
        if output.is_relative_to(root.resolve()):
            raise ValueError(f"Report output must be outside the {label} root: {output}")
    if output == scorer.resolve():
        raise ValueError("Report output must not overwrite the scorer")
    return output


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.",
            suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            json.dump(report, handle, ensure_ascii=False, indent=2, allow_nan=False)
            handle.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--answer-root", type=Path, required=True)
    parser.add_argument("--scorer", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="JSON report outside the answer/data roots")
    args = parser.parse_args(argv)
    try:
        output = validate_output_path(args.output, args.data_root, args.answer_root, args.scorer)
        scorer = load_scorer(args.scorer)
        report = evaluate_run(args.data_root, args.answer_root, scorer)
        report["scorer"] = str(args.scorer.resolve())
        report["scorer_sha256"] = hashlib.sha256(args.scorer.read_bytes()).hexdigest()
        write_report(output, report)
    except Exception as exc:
        print(f"Evaluation failed: {exc}", file=sys.stderr)
        return 1
    print(format_table(report))
    print(f"JSON report: {output}")
    summary = report["summary"]
    if summary["status_counts"]["error"] or summary["diagnostics_errors"]:
        return 1
    if summary["status_counts"]["missing"] or summary["status_counts"]["invalid"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
