#!/usr/bin/env python3
"""Run an image's agent with allowlisted, credential-free diagnostics.

Mount this file separately into the baseline image and set PYRAPI_TRACE_ROOT
to a writable directory outside ANSWER_PATH. No model stream is intercepted.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


TEXT_FILES = (
    "TASK.md", "JUDGE.md", "notes.md", "compare.md",
    "draft_a.json", "draft_b.json", "shared/BLACKBOARD.md",
    "work/coverage.md", "work/candidates.md", "work/verdict.md",
    "work/completion.report.json",
    "work/answer.manifest.json", "work/answer.report.json",
)
RULE_DIRS = ("work/rules", "work/rules_a", "work/rules_b", "shared/tools")
INFO_FIELDS = (
    "seconds", "cost", "messages", "input_tokens", "cache_share", "cap_min",
    "thinking", "stopped", "answer_ids", "notes_chars",
)
MAX_FILE_BYTES = 1_048_576
MAX_RULE_FILES = 256
MAX_HELPER_FILES = 64


def _component(value):
    value = str(value)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value):
        return value
    readable = re.sub(r"[^A-Za-z0-9_.-]", "_", value).lstrip(".")[:80] or "scene"
    return readable + "-" + hashlib.sha256(value.encode()).hexdigest()[:12]


def _json_write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


class BaselineTrace:
    """Temporary wrappers around publication and lifecycle boundaries only."""

    def __init__(self, root, runner_module, agents_class):
        self.root = Path(root)
        self.runner = runner_module
        self.agents_class = agents_class
        self.local = threading.local()
        self.lock = threading.Lock()
        self.versions = Counter()
        self.errors = Counter()
        self.originals = {}

    def _attempt(self, kind, operation, *args):
        try:
            return operation(*args)
        except Exception:
            # Exception messages can contain sensitive inputs; retain counts only.
            with self.lock:
                self.errors[kind] += 1
            return None

    def _copy_file(self, source_root, relative, target_root):
        source = source_root / relative
        for part in (source, *source.parents):
            if part == source_root.parent:
                break
            if part.is_symlink():
                return {"path": relative.as_posix(), "omitted": "symlink"}
        try:
            info = source.stat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode):
            return {"path": relative.as_posix(), "omitted": "not_regular"}
        if info.st_size > MAX_FILE_BYTES:
            return {"path": relative.as_posix(), "omitted": "size_limit"}
        data = source.read_bytes()
        secret = os.environ.get("OPENAI_API_KEY", "").encode("utf-8")
        redacted = bool(secret and secret in data)
        if redacted:
            data = data.replace(secret, b"[REDACTED]")
        target = target_root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return {
            "path": relative.as_posix(), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "redacted": redacted,
        }

    def _copy_rules(self, source_root, target_root, directories=RULE_DIRS):
        entries = []
        for directory in directories:
            start = source_root / directory
            if not start.is_dir() or start.is_symlink():
                continue
            for current, dirs, files in os.walk(start, followlinks=False):
                dirs[:] = sorted(d for d in dirs
                                 if not d.startswith(".")
                                 and not (Path(current) / d).is_symlink())
                for filename in sorted(files):
                    if filename.startswith(".") or not filename.endswith(".py"):
                        continue
                    if len(entries) >= MAX_RULE_FILES:
                        entries.append({"omitted": "rule_count_limit"})
                        return entries
                    relative = (Path(current) / filename).relative_to(source_root)
                    entry = self._copy_file(source_root, relative, target_root)
                    if entry:
                        entries.append(entry)
        return entries

    def _scene_root(self, scene):
        return self.root / "scenes" / _component(scene)

    def _copy_helpers(self, source_root, target_root):
        work = source_root / "work"
        if not work.is_dir() or work.is_symlink():
            return []
        entries = []
        for path in sorted(work.glob("*.py")):
            if path.name.startswith("."):
                continue
            if len(entries) >= MAX_HELPER_FILES:
                entries.append({"omitted": "helper_count_limit"})
                break
            entry = self._copy_file(source_root, path.relative_to(source_root), target_root)
            if entry:
                entries.append(entry)
        return entries

    def publication(self, path, prediction):
        scope = getattr(self.local, "scope", None)
        scene, role = scope if scope else (Path(path).parent.name, "initial")
        if scene is None:
            scene = Path(path).parent.name
        with self.lock:
            self.versions[(scene, role)] += 1
            version = self.versions[(scene, role)]
        destination = self._scene_root(scene) / "published" / _component(role)
        _json_write(destination / f"{version:04d}.json", prediction)

    def round_finished(self, agent, scene, role, returned=None, error_type=None):
        destination = self._scene_root(scene) / _component(role)
        slug = re.sub(r"[^A-Za-z0-9_.-]", "-", scene)
        workspace = Path(agent.root) / f"ws-{slug}-{role}" if agent.root else None
        files, rules, helpers = [], [], []
        if workspace and workspace.is_dir():
            paths = [Path(p) for p in TEXT_FILES]
            paths.append(Path("answers") / f"{scene}.json")
            for relative in paths:
                entry = self._copy_file(workspace, relative, destination)
                if entry:
                    files.append(entry)
            rules = self._copy_rules(workspace, destination)
            helpers = self._copy_helpers(workspace, destination)
        info = returned if isinstance(returned, dict) else agent.results.get(f"{scene}/{role}", {})
        _json_write(destination / "info.json",
                    {key: info[key] for key in INFO_FIELDS if key in info})
        draft = agent.drafts.get((scene, role))
        if draft is not None:
            _json_write(destination / "controller_draft.json", draft)
        _json_write(destination / "manifest.json", {
            "scene": scene, "role": role, "exception_type": error_type,
            "files": files, "rule_files": rules, "helper_files": helpers,
        })

    def fallbacks_built(self, agent):
        for scene, prediction in agent.fallback.items():
            _json_write(self._scene_root(scene) / "fallback.json", prediction)
        for scene, report in agent.reports.items():
            path = self._scene_root(scene) / "compare.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(report, encoding="utf-8")

    def before_cleanup(self, agent):
        self.fallbacks_built(agent)
        for tag, info in agent.results.items():
            scene, role = tag.rsplit("/", 1)
            manifest = self._scene_root(scene) / _component(role) / "manifest.json"
            if not manifest.exists():
                self.round_finished(agent, scene, role, info)
        if agent.shared and Path(agent.shared).is_dir():
            shared = Path(agent.shared)
            target = self.root / "shared"
            entry = self._copy_file(shared, Path("BLACKBOARD.md"), target)
            rules = self._copy_rules(shared, target, ("tools",))
            _json_write(target / "manifest.json", {
                "files": [entry] if entry else [], "rule_files": rules,
            })
        _json_write(self.root / "controller_summary.json", {
            "cost": agent.cost, "messages": agent.messages,
            "tokens_in": agent.tokens_in, "tokens_cache": agent.tokens_cache,
            "tokens_out": agent.tokens_out,
            "results": {
                tag: {key: info[key] for key in INFO_FIELDS if key in info}
                for tag, info in agent.results.items()
            },
        })

    def __enter__(self):
        self.root.mkdir(parents=True, exist_ok=True)
        _json_write(self.root / "trace_policy.json", {
            "format_version": 2, "files": list(TEXT_FILES),
            "answer_files": ["answers/<scene>.json", "controller_draft.json"],
            "published": "The exact prediction passed to a successful runner._write.",
            "rule_directories": list(RULE_DIRS), "rule_extension": ".py",
            "max_file_bytes": MAX_FILE_BYTES, "max_rule_files": MAX_RULE_FILES,
            "helper_glob": "work/*.py", "max_helper_files": MAX_HELPER_FILES,
            "excluded": [".agent", "scenes", "work/hits/*.jsonl", "environment",
                         "stdout", "stderr", "model_messages"],
        })
        self.originals = {
            "write": self.runner._write,
            "round": self.agents_class.run_scene,
            "fallback": self.agents_class._build_fallbacks,
            "cleanup": self.agents_class.cleanup,
        }
        trace = self

        @functools.wraps(self.originals["write"])
        def write(path, prediction):
            result = trace.originals["write"](path, prediction)
            trace._attempt("publication", trace.publication, path, prediction)
            return result

        @functools.wraps(self.originals["round"])
        def run_scene(agent, name, index_path, data_dir, role, money, minutes):
            prior = getattr(trace.local, "scope", None)
            trace.local.scope = (name, role)
            result, error_type = None, None
            try:
                result = trace.originals["round"](
                    agent, name, index_path, data_dir, role, money, minutes)
                return result
            except BaseException as exc:
                error_type = type(exc).__name__
                raise
            finally:
                trace._attempt("round", trace.round_finished,
                               agent, name, role, result, error_type)
                trace.local.scope = prior

        @functools.wraps(self.originals["fallback"])
        def build_fallbacks(agent, scenarios):
            prior = getattr(trace.local, "scope", None)
            trace.local.scope = (None, "fallback")
            try:
                return trace.originals["fallback"](agent, scenarios)
            finally:
                trace._attempt("fallback", trace.fallbacks_built, agent)
                trace.local.scope = prior

        @functools.wraps(self.originals["cleanup"])
        def cleanup(agent):
            trace._attempt("cleanup", trace.before_cleanup, agent)
            return trace.originals["cleanup"](agent)

        self.runner._write = write
        self.agents_class.run_scene = run_scene
        self.agents_class._build_fallbacks = build_fallbacks
        self.agents_class.cleanup = cleanup
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.runner._write = self.originals["write"]
        self.agents_class.run_scene = self.originals["round"]
        self.agents_class._build_fallbacks = self.originals["fallback"]
        self.agents_class.cleanup = self.originals["cleanup"]
        self._attempt("summary", _json_write, self.root / "trace_summary.json", {
            "capture_errors": dict(self.errors),
            "published_versions": [
                {"scene": scene, "role": role, "count": count}
                for (scene, role), count in sorted(self.versions.items())
            ],
            "exception_type": exc_type.__name__ if exc_type else None,
        })
        return False


def main():
    trace_dir = os.environ.get("PYRAPI_TRACE_ROOT", "").strip()
    if not trace_dir:
        raise SystemExit("Set PYRAPI_TRACE_ROOT to a directory outside ANSWER_PATH.")
    project = Path(__file__).resolve().parent.parent
    if (project / "submission_agent").is_dir():
        sys.path.insert(0, str(project))
    from submission_agent import runner, session

    trace_parent = Path(trace_dir).resolve()
    if runner.ANSWER_PATH:
        answer_root = Path(runner.ANSWER_PATH).resolve()
        if trace_parent.is_relative_to(answer_root) or answer_root.is_relative_to(trace_parent):
            raise SystemExit("PYRAPI_TRACE_ROOT and ANSWER_PATH must not overlap.")
    trace_parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    trace_root = Path(tempfile.mkdtemp(prefix=f"run-{timestamp}-", dir=trace_parent))
    with BaselineTrace(trace_root, runner, session.BlackboardAgents) as trace:
        result = runner.main()
        trace._attempt("exit", _json_write, trace_root / "runner_exit.json",
                       {"exit_code": result})
    print(f"[trace] diagnostics: {trace_root}", file=sys.stderr)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
