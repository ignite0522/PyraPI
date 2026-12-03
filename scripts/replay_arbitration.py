#!/usr/bin/env python3
"""Compare TA merge policies on saved A/B answers without changing any file.

All replayed policies use the same ordered physical-ID union. Policies and
review tables are built before labels are loaded; gold is used only to score
and explain the already-fixed outputs. The recorded J is not rerun.

Example:
    python3 -B scripts/replay_arbitration.py --run-root /path/to/run-one \
        --run-root /path/to/run-two --data-root /path/to/train \
        --scorer /path/to/score_predictions_v2.py --format json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from fractions import Fraction
from pathlib import Path

from compare_stages import STAGES, find_trace_root, select_prediction
from evaluate_run import load_scorer
from trace_baseline import _component


TA_LIMIT = 3
STRATEGIES = {
    "original": "Frozen v19c policy: full-list common IDs first, then A/B interleaving; keep 10.",
    "a_top3_fill": "Keep A's original scoring window in order; fill from B's scoring window.",
    "b_top3_fill": "Symmetric control: keep B's scoring window, then fill from A.",
    "alternate_top3": "Interleave the two scoring windows without a common-ID promotion.",
    "rrf_all_k60": "Reciprocal-rank fusion over complete lists, k=60.",
    "rrf_top3_k60": "Reciprocal-rank fusion over original scoring windows only, k=60.",
    "rrf_top3_k1": "Reciprocal-rank fusion over original scoring windows only, k=1.",
}


def unique(values):
    return list(dict.fromkeys(values))


def tactic_lists(document):
    return {
        tactic: values[:] if isinstance(values, list) else [values]
        for tactic, values in document["ta_physical_ids"].items()
    }


def scoring_window(values):
    # Duplicate IDs still consume positions in the official scorer's window.
    return unique(values[:TA_LIMIT])


def interleave(left, right):
    return (
        [value for pair in zip(left, right) for value in pair]
        + left[len(right):] + right[len(left):]
    )


def reciprocal_rank_fusion(left, right, k):
    scores = {}
    order = unique(left + right)
    order_index = {value: index for index, value in enumerate(order)}
    for values in (left, right):
        seen = set()
        for rank, value in enumerate(values, 1):
            if value not in seen:
                scores[value] = scores.get(value, Fraction()) + Fraction(1, k + rank)
                seen.add(value)
    return sorted(order, key=lambda value: (-scores[value], order_index[value]))[:TA_LIMIT]


def merge_prediction(a, b, strategy):
    """Pure label-free policy; no files, scorer, or training metadata are used."""
    if strategy not in STRATEGIES:
        raise ValueError(f"Unknown strategy: {strategy}")
    ta_a, ta_b = tactic_lists(a), tactic_lists(b)
    tactics = {}
    for tactic in sorted(set(ta_a) | set(ta_b)):
        left, right = ta_a.get(tactic, []), ta_b.get(tactic, [])
        head_a, head_b = scoring_window(left), scoring_window(right)
        if strategy == "original":
            common = [value for value in left if value in right]
            chosen = unique(common + interleave(left, right))[:10]
        elif strategy == "a_top3_fill":
            chosen = unique(head_a + head_b)[:TA_LIMIT]
        elif strategy == "b_top3_fill":
            chosen = unique(head_b + head_a)[:TA_LIMIT]
        elif strategy == "alternate_top3":
            chosen = unique(interleave(head_a, head_b))[:TA_LIMIT]
        elif strategy == "rrf_all_k60":
            chosen = reciprocal_rank_fusion(left, right, 60)
        else:
            k = 1 if strategy == "rrf_top3_k1" else 60
            chosen = reciprocal_rank_fusion(left[:TA_LIMIT], right[:TA_LIMIT], k)
        if chosen:
            tactics[tactic] = chosen
    return {
        "ta_physical_ids": tactics,
        "physical_id_set": unique(a["physical_id_set"] + b["physical_id_set"]),
    }


def review_rows(a, b, merged):
    """Gold-free candidate conflicts suitable for a separate judge input."""
    ta_a, ta_b, ta_m = map(tactic_lists, (a, b, merged))
    rows = []
    for tactic in sorted(set(ta_a) | set(ta_b)):
        left, right = ta_a.get(tactic, []), ta_b.get(tactic, [])
        head_a, head_b = scoring_window(left), scoring_window(right)
        selected = scoring_window(ta_m.get(tactic, []))
        ranks_a = {value: left.index(value) + 1 for value in unique(left)}
        ranks_b = {value: right.index(value) + 1 for value in unique(right)}
        tail_common = [
            value for value in unique(left)
            if value in ranks_b and ranks_a[value] > TA_LIMIT and ranks_b[value] > TA_LIMIT
        ]
        deferred_a = [value for value in head_a if value not in selected]
        deferred_b = [value for value in head_b if value not in selected]
        rows.append({
            "tactic": tactic,
            "A_scoring_window": head_a,
            "B_scoring_window": head_b,
            "selected_scoring_window": selected,
            "A_deferred_scored_candidates": deferred_a,
            "B_deferred_scored_candidates": deferred_b,
            "shared_only_beyond_both_windows": tail_common,
            "selected_outside_both_windows": [
                value for value in selected if value not in set(head_a + head_b)
            ],
            "selected_source_ranks": [
                {"id": value, "A": ranks_a.get(value), "B": ranks_b.get(value)}
                for value in selected
            ],
            "one_sided_tactic": (
                "B" if tactic not in ta_a else "A" if tactic not in ta_b else None
            ),
            "requires_review": (
                head_a != head_b or bool(tail_common) or bool(deferred_a or deferred_b)
            ),
        })
    return rows


def correct_tactics(gold, prediction):
    return {
        tactic for tactic, values in tactic_lists(prediction).items()
        if set(values[:TA_LIMIT]).intersection(gold["ta_physical_ids"].get(tactic, []))
    }


def score_result(scorer, gold, prediction):
    report = scorer.score_submission(gold, prediction, ta_evidence_limit=TA_LIMIT)
    return {
        key: report[key] for key in (
            "score", "ta_stage", "physical_id_set",
            "storyline_attack_steps", "weighted_contributions",
        )
    }


def replay_scene(scene, trace, scorer):
    documents, provenance, snapshots = {}, {}, {}
    for stage in STAGES:
        selected = select_prediction(
            trace / "scenes" / _component(scene.name), scene.name, stage, scorer,
        )
        path = selected["path"]
        if path is None:
            raise ValueError(f"Missing saved stage: {scene.name}/{stage}")
        data = path.read_bytes()
        document = json.loads(data)
        scorer.parse_prediction(document, ta_evidence_limit=TA_LIMIT)
        documents[stage] = document
        snapshots[path] = data
        provenance[stage] = {
            "path": str(path), "source_kind": selected["source_kind"],
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    a, b = documents["A"], documents["B"]
    predictions = {name: merge_prediction(a, b, name) for name in STRATEGIES}
    reviews = {name: review_rows(a, b, document) for name, document in predictions.items()}
    physical_union = predictions["original"]["physical_id_set"]
    if any(document["physical_id_set"] != physical_union for document in predictions.values()):
        raise AssertionError("A TA policy changed physical evidence")

    # Every policy is fixed above. Labels cannot affect candidate selection.
    gold_path = scene / "Label.json"
    gold_bytes = gold_path.read_bytes()
    gold = json.loads(gold_bytes)
    scorer.parse_gold_labels(gold)
    observed = {
        stage: score_result(scorer, gold, document)
        for stage, document in documents.items()
    }
    original_score = score_result(scorer, gold, predictions["original"])["score"]
    same_physical = set(documents["fallback"]["physical_id_set"]) == set(physical_union)
    correct_a, correct_b = correct_tactics(gold, a), correct_tactics(gold, b)
    strategies = {}
    for name, prediction in predictions.items():
        metrics = score_result(scorer, gold, prediction)
        correct = correct_tactics(gold, prediction)
        strategies[name] = {
            **metrics,
            "delta_vs_original_replay": metrics["score"] - original_score,
            "delta_vs_saved_fallback": (
                metrics["score"] - observed["fallback"]["score"] if same_physical else None
            ),
            "ta_physical_ids": prediction["ta_physical_ids"],
            "review_rows_without_gold": reviews[name],
            "offline_gold_diagnostics": {
                "correct_tactics": sorted(correct),
                "lost_correct_A_tactics": sorted(correct_a - correct),
                "lost_correct_B_tactics": sorted(correct_b - correct),
                "correct_ids_in_scoring_window": {
                    tactic: [
                        value for value in scoring_window(values)
                        if value in gold["ta_physical_ids"].get(tactic, [])
                    ]
                    for tactic, values in tactic_lists(prediction).items()
                },
            },
        }
    for path, data in snapshots.items():
        if path.read_bytes() != data:
            raise RuntimeError(f"Saved input changed during replay: {path}")
    if gold_path.read_bytes() != gold_bytes:
        raise RuntimeError(f"Gold input changed during replay: {gold_path}")
    return {
        "scene": scene.name, "inputs": provenance, "inputs_unchanged": True,
        "gold_sha256": hashlib.sha256(gold_bytes).hexdigest(),
        "physical_union_count": len(physical_union),
        "physical_union_exceeds_controller_400_id_limit": len(physical_union) > 400,
        "saved_fallback_physical_matches_union": same_physical,
        "original_replay_exactly_matches_saved_fallback": (
            predictions["original"] == documents["fallback"]
        ),
        "observed_stages": observed, "strategies": strategies,
    }


def replay_run(run_root, data_root, scorer):
    run_root = run_root.resolve()
    trace = find_trace_root(run_root)
    if trace is None:
        raise ValueError(f"No saved diagnostics in {run_root}")
    scenes = sorted(
        path for path in data_root.iterdir()
        if path.is_dir() and (path / "Label_Index.json").is_file()
    )
    if not scenes:
        raise ValueError(f"No indexed scenes in {data_root}")
    rows = [replay_scene(scene, trace, scorer) for scene in scenes]
    return {
        "run_root": str(run_root), "trace_root": str(trace),
        "scene_count": len(rows),
        "observed_stage_means": {
            stage: math.fsum(row["observed_stages"][stage]["score"] for row in rows) / len(rows)
            for stage in STAGES
        },
        "strategy_means": {
            name: math.fsum(row["strategies"][name]["score"] for row in rows) / len(rows)
            for name in STRATEGIES
        },
        "scenes": rows,
    }


def format_report(report):
    lines = ["Read-only TA replay: physical union is fixed; recorded J was not rerun."]
    for run in report["runs"]:
        lines.extend(("", Path(run["run_root"]).name))
        lines.append("Recorded means: " + ", ".join(
            f"{stage}={score:.9f}" for stage, score in run["observed_stage_means"].items()
        ))
        header = ["Strategy", *(row["scene"] for row in run["scenes"]), "Macro"]
        rows = [
            [
                name,
                *(f"{row['strategies'][name]['score']:.9f}" for row in run["scenes"]),
                f"{run['strategy_means'][name]:.9f}",
            ]
            for name in STRATEGIES
        ]
        widths = [max(len(row[i]) for row in [header, *rows]) for i in range(len(header))]
        lines.extend(
            "  ".join(value.ljust(width) for value, width in zip(row, widths))
            for row in [header, ["-" * width for width in widths], *rows]
        )
        mismatches = [
            row["scene"] for row in run["scenes"]
            if not row["original_replay_exactly_matches_saved_fallback"]
        ]
        lines.append("Original policy matches saved fallback: " + (
            "all scenes" if not mismatches else "mismatch in " + ", ".join(mismatches)
        ))
    lines.append("Policies never use gold to choose candidates or select a winner.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, action="append", required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--scorer", type=Path, required=True)
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args(argv)
    try:
        scorer = load_scorer(args.scorer)
        if not callable(getattr(scorer, "score_submission", None)):
            raise ValueError("Scorer must provide score_submission for in-memory evaluation")
        scorer_before = args.scorer.read_bytes()
        report = {
            "kind": "offline-ta-arbitration-replay",
            "ta_evidence_limit": TA_LIMIT,
            "strategies": STRATEGIES,
            "selection_policy": "Latest valid saved A/J/fallback; captured B. Never best-scoring.",
            "physical_policy": "Fixed ordered A/B union for all replays; controller size cap is "
                               "not applied. Saved-fallback deltas require matching physical sets.",
            "warning": "Counterfactual fallback scores only, not model or judge reruns. "
                       "No label-dependent selection, automatic winner, or file output.",
            "scorer": str(args.scorer.resolve()),
            "scorer_sha256": hashlib.sha256(scorer_before).hexdigest(),
            "data_root": str(args.data_root.resolve()),
            "runs": [
                replay_run(root, args.data_root.resolve(), scorer) for root in args.run_root
            ],
        }
        if args.scorer.read_bytes() != scorer_before:
            raise RuntimeError("Scorer changed during replay")
    except Exception as exc:
        print(f"Arbitration replay failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.format == "json"
          else format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
