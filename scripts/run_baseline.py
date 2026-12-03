#!/usr/bin/env python3
"""Evaluate a prebuilt image against training inputs without exposing labels."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from evaluate_run import evaluate_run, format_table, load_scorer, write_report


PROJECT = Path(__file__).resolve().parent.parent
IGNORED_SOURCE_NAMES = (".DS_Store", "__pycache__", ".pytest_cache")
IGNORED_SOURCE_SUFFIXES = (".pyc", ".pyo", ".pyd")


def output(command, cwd=None):
    return subprocess.check_output(command, cwd=cwd, text=True).strip()


def discover(data_root):
    return sorted(
        path for path in data_root.iterdir()
        if path.is_dir()
        and (path / "Label_Index.json").is_file()
        and (path / "data").is_dir()
    )


def source_hashes(root):
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((root / "submission_agent").rglob("*"))
        if path.is_file()
        and not any(part in IGNORED_SOURCE_NAMES or part.startswith("._")
                    for part in path.relative_to(root).parts)
        and path.suffix not in IGNORED_SOURCE_SUFFIXES
    }


def image_source_hashes(image):
    script = (
        "import hashlib,json; from pathlib import Path; "
        "root=Path('/opt/contest'); "
        "print(json.dumps({p.relative_to(root).as_posix():"
        "hashlib.sha256(p.read_bytes()).hexdigest() "
        "for p in sorted((root/'submission_agent').rglob('*')) "
        "if p.is_file() "
        f"and not any(part in {IGNORED_SOURCE_NAMES!r} or part.startswith('._') "
        "for part in p.relative_to(root).parts) "
        f"and p.suffix not in {IGNORED_SOURCE_SUFFIXES!r}}}))"
    )
    return json.loads(output([
        "docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
        "--entrypoint", "python3", image, "-c", script,
    ]))


def docker_command(args, run_root, scenes, container_name):
    command = [
        "docker", "run", "--rm", "--platform", "linux/amd64",
        "--name", container_name,
        "-e", "OPENAI_API_KEY",
        "-e", f"OPENAI_BASE_URL={args.base_url}",
        "-e", f"OPENAI_MODEL={json.dumps([args.model])}",
        "-e", "ANSWER_PATH=/output",
        "-e", "DATA_PATH=/data",
        "-e", "PYRAPI_TRACE_ROOT=/diagnostics",
        "-e", "PLATFORM_LIMIT_YUAN=3",
        "-e", f"LLM_BUDGET_YUAN={args.stop_yuan}",
        "-e", f"PI_WORKERS={args.workers}",
        "-e", f"PI_DEADLINE_MIN={args.deadline_minutes}",
        "--mount", f"type=bind,source={run_root / 'answers'},target=/output",
        "--mount", f"type=bind,source={run_root / 'diagnostics'},target=/diagnostics",
        "--mount",
        f"type=bind,source={PROJECT / 'scripts' / 'trace_baseline.py'},"
        "target=/bootstrap/trace_baseline.py,readonly",
    ]
    for scene in scenes:
        for name in ("Label_Index.json", "data"):
            command.extend([
                "--mount",
                f"type=bind,source={scene / name},target=/data/{scene.name}/{name},readonly",
            ])
    command.extend(["--entrypoint", "python3", args.image, "/bootstrap/trace_baseline.py"])
    return command


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="pyrapi:v19c-baseline-9cad75d")
    parser.add_argument("--data-root", type=Path, default=PROJECT.parent / "train")
    parser.add_argument(
        "--scorer", type=Path,
        default=PROJECT.parent / "\u53c2\u8d5b\u8005\u521d\u59cbDocker" / "scoring" / "score_predictions_v2.py",
    )
    parser.add_argument("--output-root", type=Path, default=PROJECT / ".local-output")
    parser.add_argument("--label", default="baseline", help="Short lowercase experiment name.")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--base-url", default="https://api.deepseek.com/v1")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--deadline-minutes", type=float, default=52)
    parser.add_argument(
        "--stop-yuan", type=float, default=2.4,
        help="Existing controller's estimated-cost stop; reserves headroom below the 3-yuan training limit.",
    )
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", args.label):
        parser.error("Use a 1-48 character lowercase label containing letters, digits, '_' or '-'.")
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        parser.error("Set OPENAI_API_KEY in the process environment.")
    if (args.workers < 1 or not math.isfinite(args.stop_yuan)
            or args.stop_yuan <= 0 or args.stop_yuan > 3):
        parser.error("Use positive workers and an estimated-cost stop in (0, 3].")
    if not math.isfinite(args.deadline_minutes) or not 0 < args.deadline_minutes <= 60:
        parser.error("Use a finite deadline in (0, 60] minutes.")
    data_root = args.data_root.resolve()
    scenes = discover(data_root)
    if not scenes:
        parser.error("No training inputs found.")
    output_root = args.output_root.resolve()
    if output_root.is_relative_to(data_root):
        parser.error("Output must be outside the training data.")
    scorer = load_scorer(args.scorer)
    image_tag = args.image
    image = json.loads(output(["docker", "image", "inspect", image_tag]))[0]
    if image["Architecture"] != "amd64":
        parser.error("The evaluation image must be built for linux/amd64.")
    args.image = image["Id"]
    host_hashes = source_hashes(PROJECT)
    image_hashes = image_source_hashes(args.image)
    if host_hashes != image_hashes:
        parser.error("Host submission_agent sources do not match the prebuilt image.")
    stamp = datetime.now(timezone(timedelta(hours=8))).strftime("%Y%m%d-%H%M%S")
    run_root = output_root / f"{args.label}-{stamp}"
    run_root.mkdir(parents=True, exist_ok=False)
    for name in ("answers", "diagnostics", "reports"):
        (run_root / name).mkdir()
    container_name = f"pyrapi-{args.label}-{stamp}"
    command = docker_command(args, run_root, scenes, container_name)
    metadata = {
        "kind": "image-evaluation",
        "label": args.label,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "git_revision": output(["git", "rev-parse", "HEAD"], PROJECT),
        "image_tag": image_tag,
        "image_id": image["Id"],
        "image_architecture": image["Architecture"],
        "host_source_sha256": host_hashes,
        "image_source_sha256": image_hashes,
        "bootstrap_sha256": hashlib.sha256(
            (PROJECT / "scripts" / "trace_baseline.py").read_bytes()
        ).hexdigest(),
        "model": args.model,
        "base_url": args.base_url,
        "scenes": [scene.name for scene in scenes],
        "workers": args.workers,
        "deadline_minutes": args.deadline_minutes,
        "platform_limit_yuan": 3,
        "estimated_cost_stop_yuan": args.stop_yuan,
        "cost_note": "The original estimator uses competition prices and cache ratio 0.1. "
                     "It is not a provider invoice or a hard in-flight reservation.",
        "labels_mounted": False,
        "docker_command": command,
    }
    write_report(run_root / "metadata.json", metadata)
    print(f"Run directory: {run_root}", flush=True)
    process = None
    returncode = 1
    try:
        with (run_root / "controller.log").open("w", encoding="utf-8") as log:
            process = subprocess.Popen(
                command, cwd=PROJECT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
            )
            for line in process.stdout:
                line = line.replace(key, "[REDACTED]")
                log.write(line)
                log.flush()
                print(line, end="", flush=True)
            returncode = process.wait()
    except KeyboardInterrupt:
        metadata["interrupted"] = True
        returncode = 130
    finally:
        if process is not None and process.poll() is None:
            subprocess.run(
                ["docker", "stop", "--time", "5", container_name],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
            )
            process.wait(timeout=30)
        metadata["finished_at"] = datetime.now(timezone.utc).isoformat()
        metadata["container_exit_code"] = returncode
        write_report(run_root / "metadata.json", metadata)
    report = evaluate_run(data_root, run_root / "answers", scorer)
    report["scorer"] = str(args.scorer.resolve())
    report["scorer_sha256"] = hashlib.sha256(args.scorer.read_bytes()).hexdigest()
    write_report(run_root / "reports" / "baseline.json", report)
    print(format_table(report), flush=True)
    summary = report["summary"]
    print(f"Baseline report: {run_root / 'reports' / 'baseline.json'}", flush=True)
    return returncode or (2 if summary["status_counts"]["missing"]
                         or summary["status_counts"]["invalid"]
                         or summary["status_counts"]["error"]
                         or summary["diagnostics_errors"] else 0)


if __name__ == "__main__":
    raise SystemExit(main())
