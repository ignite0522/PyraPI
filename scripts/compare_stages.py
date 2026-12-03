#!/usr/bin/env python3
"""Score A/B/fallback/J artifacts from one baseline run, outside the agent.

Missing stages have a null score. Stage macro means include all training scenes
with missing/invalid/error stages counted as zero and coverage reported separately.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from evaluate_run import load_scorer, scene_diagnostics, validate_output_path, write_report
from trace_baseline import _component


STAGES = ("A", "B", "fallback", "J")
PAIRS = (("A", "B"), ("A", "fallback"), ("fallback", "J"), ("A", "J"))


def find_trace_root(run_root: Path, trace_run: str | None = None) -> Path | None:
    diagnostics = (run_root / "diagnostics").resolve()
    if trace_run:
        selected = Path(trace_run)
        selected = (selected if selected.is_absolute() else diagnostics / selected).resolve()
        if not selected.is_relative_to(diagnostics) or not selected.is_dir():
            raise ValueError("--trace-run must name a directory inside this run's diagnostics")
        return selected
    candidates = sorted(path for path in diagnostics.glob("run*") if path.is_dir())
    if len(candidates) > 1:
        raise ValueError("Multiple diagnostic runs found; select one with --trace-run")
    return candidates[0] if candidates else None


def select_prediction(scene_root: Path, scene: str, stage: str, scorer) -> dict:
    """Prefer the latest valid publication, never the highest-scoring candidate."""
    rejected = []
    if stage != "B":
        publications = [
            path for path in (scene_root / "published" / stage).glob("*.json")
            if path.is_file() and path.stem.isdigit()
        ]
        publications.sort(key=lambda path: int(path.stem), reverse=True)
        for path in publications:
            try:
                scorer.parse_prediction(json.loads(path.read_text(encoding="utf-8")))
            except Exception as exc:
                rejected.append({"path": str(path), "error_type": type(exc).__name__})
                continue
            return {"path": path, "source_kind": "published", "rejected_published": rejected}
    draft = (
        scene_root / "fallback.json" if stage == "fallback"
        else scene_root / stage / "answers" / f"{scene}.json"
    )
    if draft.is_file():
        return {
            "path": draft,
            "source_kind": "fallback_file" if stage == "fallback" else "workspace_answer",
            "rejected_published": rejected,
        }
    if rejected:
        return {
            "path": Path(rejected[0]["path"]), "source_kind": "invalid_published",
            "rejected_published": rejected,
        }
    return {"path": None, "source_kind": "missing", "rejected_published": []}


def score_stage(scene: Path, selection: dict, scorer) -> dict:
    path = selection["path"]
    provenance = {
        "source": str(path) if path is not None else None,
        "source_kind": selection["source_kind"],
        "rejected_published": selection["rejected_published"],
    }
    if path is None:
        return {**provenance, "status": "missing", "score": None}
    try:
        result = scorer.evaluate_files(scene / "Label.json", path)
    except Exception as exc:
        result = {"status": "system_error", "score": 0, "logs": str(exc)}
    official_status = result.get("status")
    status = {"ok": "ok", "submission_error": "invalid"}.get(official_status, "error")
    row = {
        **result, **provenance, "status": status, "scoring_status": official_status,
        "score": float(result["score"]) if status != "error" else None,
    }
    if status == "ok":
        try:
            row["diagnostics"] = scene_diagnostics(scene, path, scorer, usable=True)
        except Exception as exc:
            row["diagnostics_error"] = str(exc)
    return row


def compare_stages(run_root: Path, data_root: Path, scorer, trace_run: str | None = None) -> dict:
    run_root, data_root = run_root.resolve(), data_root.resolve()
    if not run_root.is_dir():
        raise ValueError(f"Baseline run does not exist: {run_root}")
    if not data_root.is_dir():
        raise ValueError(f"Training data does not exist: {data_root}")
    scenes = sorted(
        path for path in data_root.iterdir()
        if path.is_dir()
        and ((path / "Label_Index.json").is_file() or (path / "Label.json").is_file())
    )
    if not scenes:
        raise ValueError("No training scenes found")
    trace_root = find_trace_root(run_root, trace_run)
    rows = []
    for scene in scenes:
        stages = {}
        for stage in STAGES:
            selection = (
                select_prediction(trace_root / "scenes" / _component(scene.name), scene.name, stage, scorer)
                if trace_root else
                {"path": None, "source_kind": "missing", "rejected_published": []}
            )
            stages[stage] = score_stage(scene, selection, scorer)
        deltas = {}
        for before, after in PAIRS:
            left, right = stages[before], stages[after]
            name = f"{after}_minus_{before}"
            deltas[name] = None
            if left["status"] == right["status"] == "ok":
                deltas[name] = {
                    "score": right["score"] - left["score"],
                    "weighted_points": {
                        component: 100 * (right["weighted_contributions"][component] - value)
                        for component, value in left["weighted_contributions"].items()
                    },
                }
        rows.append({"scene": scene.name, "stages": stages, "deltas": deltas})

    summaries = {}
    for stage in STAGES:
        results = [row["stages"][stage] for row in rows]
        valid = [result["score"] for result in results if result["status"] == "ok"]
        statuses = Counter(result["status"] for result in results)
        summaries[stage] = {
            "valid_scenes": len(valid),
            "total_scenes": len(rows),
            "coverage": len(valid) / len(rows),
            "macro_mean_zero_filled": math.fsum(valid) / len(rows),
            "mean_valid_score": math.fsum(valid) / len(valid) if valid else None,
            "status_counts": {name: statuses[name] for name in ("ok", "missing", "invalid", "error")},
            "diagnostics_errors": sum("diagnostics_error" in result for result in results),
        }
    delta_summaries = {}
    for before, after in PAIRS:
        name = f"{after}_minus_{before}"
        values = [row["deltas"][name]["score"] for row in rows if row["deltas"][name] is not None]
        delta_summaries[name] = {
            "paired_scenes": len(values),
            "mean_paired_delta": math.fsum(values) / len(values) if values else None,
        }
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "run_root": str(run_root),
        "data_root": str(data_root),
        "trace_root": str(trace_root) if trace_root else None,
        "selection_policy": "Latest valid publication for A/J/fallback; otherwise the captured draft. "
                            "B always uses its workspace answer. Selection never uses gold labels.",
        "macro_policy": "All training scenes are included; missing/invalid/error stages count as zero "
                        "only in macro_mean_zero_filled. Coverage counts valid scored stages.",
        "delta_policy": "Deltas are calculated only when both compared stages are valid.",
        "summary": {"scene_count": len(rows), "stages": summaries, "deltas": delta_summaries},
        "scenes": rows,
    }


def format_comparison(report: dict) -> str:
    def table(headers, rows):
        widths = [max(len(str(row[i])) for row in [headers] + rows) for i in range(len(headers))]
        return [
            "  ".join(str(value).ljust(width) for value, width in zip(row, widths))
            for row in [headers, ["-" * width for width in widths]] + rows
        ]

    def score_text(result):
        if result["status"] != "ok":
            return result["status"]
        source = {"published": "P", "workspace_answer": "D", "fallback_file": "F"}[result["source_kind"]]
        return f"{result['score']:.3f}[{source}]"

    rows = []
    for row in report["scenes"]:
        delta = row["deltas"]["J_minus_fallback"]
        rows.append([
            row["scene"], *(score_text(row["stages"][stage]) for stage in STAGES),
            f"{delta['score']:+.3f}" if delta is not None else "-",
        ])
    lines = table(["Scene", "A", "B", "Fallback", "J", "J-Fallback"], rows)
    lines.append("[P] published snapshot; [D] workspace answer; [F] fallback file")
    lines.append("")
    summaries = report["summary"]["stages"]
    lines.extend(table(["Stage", "Valid/All", "Coverage", "Macro (zero-filled)", "Mean (valid)"], [
        [
            stage, f"{item['valid_scenes']}/{item['total_scenes']}", f"{item['coverage']:.1%}",
            f"{item['macro_mean_zero_filled']:.3f}",
            f"{item['mean_valid_score']:.3f}" if item["mean_valid_score"] is not None else "-",
        ]
        for stage, item in summaries.items()
    ]))
    lines.append("Missing stages are unobserved, not measured zero scores; only macro means zero-fill them.")
    for row in report["scenes"]:
        for stage, result in row["stages"].items():
            if result["rejected_published"]:
                lines.append(f"{row['scene']}/{stage}: skipped {len(result['rejected_published'])} invalid publications")
            if result["status"] in ("invalid", "error"):
                lines.append(f"{row['scene']}/{stage}: {result.get('logs', '').replace(chr(10), ' ')}")
            if "diagnostics_error" in result:
                lines.append(f"{row['scene']}/{stage} diagnostics error: {result['diagnostics_error']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--scorer", type=Path, required=True)
    parser.add_argument("--trace-run", help="Select one subdirectory of run-root/diagnostics")
    parser.add_argument("--output", type=Path, help="JSON path inside run-root/reports (default: stages.json)")
    args = parser.parse_args(argv)
    try:
        reports_root = (args.run_root / "reports").resolve()
        output = validate_output_path(
            args.output or reports_root / "stages.json",
            args.data_root, args.run_root / "answers", args.scorer,
        )
        if not output.is_relative_to(reports_root):
            raise ValueError("Stage comparison output must be inside run-root/reports")
        report = compare_stages(args.run_root, args.data_root, load_scorer(args.scorer), args.trace_run)
        report["scorer"] = str(args.scorer.resolve())
        report["scorer_sha256"] = hashlib.sha256(args.scorer.read_bytes()).hexdigest()
        write_report(output, report)
    except Exception as exc:
        print(f"Stage comparison failed: {exc}", file=sys.stderr)
        return 1
    print(format_comparison(report))
    print(f"JSON report: {output}")
    summaries = report["summary"]["stages"].values()
    if any(item["status_counts"]["error"] or item["diagnostics_errors"] for item in summaries):
        return 1
    if any(item["status_counts"]["missing"] or item["status_counts"]["invalid"] for item in summaries):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
