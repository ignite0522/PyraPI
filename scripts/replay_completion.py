#!/usr/bin/env python3
"""Replay completion diagnostics against saved answers, without model calls.

Gold labels are read only after the production tool exits. The projected score
assumes every candidate is accepted and is not a measured agent score.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from compare_stages import STAGES, find_trace_root, select_prediction
from evaluate_run import load_scorer, validate_output_path, write_report
from trace_baseline import _component


PROJECT = Path(__file__).resolve().parents[1]


def replay_scene(scene, prediction, tool, scorer):
    before = prediction.read_bytes()
    with tempfile.TemporaryDirectory(prefix="pyrapi-completion-replay-") as temporary:
        workspace = Path(temporary)
        inputs = workspace / "scenes" / scene.name
        inputs.mkdir(parents=True)
        for name in ("data", "Label_Index.json"):
            (inputs / name).symlink_to(scene / name)
        answer = workspace / "answer.json"
        answer.write_bytes(before)
        started = time.monotonic()
        subprocess.run(
            [sys.executable, "-B", str(tool), scene.name, str(answer)],
            cwd=workspace,
            env={**os.environ, "PYRAPI_WS": str(workspace)},
            check=True, capture_output=True, text=True, timeout=120,
        )
        elapsed = time.monotonic() - started
        if answer.read_bytes() != before or prediction.read_bytes() != before:
            raise RuntimeError("Completion changed an input answer")
        hits = workspace / "work/hits/completion.jsonl"
        candidates = [json.loads(line) for line in hits.read_text().splitlines() if line]
        report = json.loads((workspace / "work/completion.report.json").read_text())
        for name in ("hits_file", "report_file"):
            report.pop(name, None)
        gold = scorer.parse_gold_labels(json.loads((scene / "Label.json").read_text()))
        candidate_ids = {row["id"] for row in candidates}
        submitted = json.loads(before)
        original = scorer.evaluate_files(scene / "Label.json", prediction)
        projected = {
            **submitted,
            "physical_id_set": sorted(set(submitted["physical_id_set"]) | candidate_ids),
        }
        projected_path = workspace / "projected.json"
        projected_path.write_text(json.dumps(projected), encoding="utf-8")
        after = scorer.evaluate_files(scene / "Label.json", projected_path)
        return {
            "input_sha256": hashlib.sha256(before).hexdigest(),
            "seconds": elapsed,
            "input_unchanged": True,
            "candidate_tp": sorted(candidate_ids & gold.physical_ids),
            "candidate_fp": sorted(candidate_ids - gold.physical_ids),
            "remaining_fn": sorted(gold.physical_ids - set(projected["physical_id_set"])),
            "original_score": original["score"],
            "projected_accept_all_score": after["score"],
            "projected_delta": after["score"] - original["score"],
            "candidates": [
                {key: row[key] for key in (
                    "id", "fp", "n", "src", "event", "reason", "anchor_id", "via_id"
                )}
                for row in candidates
            ],
            "tool_report": report,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--scorer", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    reports = (args.run_root / "reports").resolve()
    output = validate_output_path(
        args.output or reports / "completion_replay.json",
        args.data_root, args.run_root / "answers", args.scorer,
    )
    if not output.is_relative_to(reports):
        parser.error("--output must be inside this run's reports directory")
    trace = find_trace_root(args.run_root)
    if trace is None:
        parser.error("The selected run has no diagnostics")
    scorer = load_scorer(args.scorer)
    tool = PROJECT / "submission_agent/workspace/complete.py"
    tool_hash = hashlib.sha256(tool.read_bytes()).hexdigest()
    logkit_hash = hashlib.sha256((tool.parent / "logkit.py").read_bytes()).hexdigest()
    rows = []
    for scene in sorted(args.data_root.resolve().iterdir()):
        if not (scene / "Label_Index.json").is_file():
            continue
        for stage in STAGES:
            selected = select_prediction(trace / "scenes" / _component(scene.name),
                                         scene.name, stage, scorer)
            if selected["path"] is None:
                continue
            result = replay_scene(scene, selected["path"], tool, scorer)
            rows.append({"scene": scene.name, "stage": stage, **result})
            print(
                f"{scene.name}/{stage}: candidates "
                f"{len(result['candidate_tp'])} TP, {len(result['candidate_fp'])} FP; "
                f"accept-all projection {result['original_score']:.3f} -> "
                f"{result['projected_accept_all_score']:.3f}; "
                f"{result['seconds']:.2f}s", flush=True,
            )
    if (hashlib.sha256(tool.read_bytes()).hexdigest() != tool_hash
            or hashlib.sha256((tool.parent / "logkit.py").read_bytes()).hexdigest() != logkit_hash):
        raise RuntimeError("Completion sources changed during replay; repeat with a stable version")
    write_report(output, {
        "kind": "offline-completion-replay",
        "note": "Projected scores assume all candidates accepted. No model was run; "
                "saved answers were not modified. This is not an agent score.",
        "tool_sha256": tool_hash,
        "logkit_sha256": logkit_hash,
        "scorer_sha256": hashlib.sha256(args.scorer.read_bytes()).hexdigest(),
        "rows": rows,
    })
    print(f"Replay report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
