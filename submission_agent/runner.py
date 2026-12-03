"""PyraPI entry point: one fresh Pi agent per scene, sharing a blackboard.

1. Every scene starts with an empty predict.json.
2. Agents: every scene gets a fresh Pi session; knowledge flows between scenes
   through shared/BLACKBOARD.md and shared/tools/.
3. Sync: every answers/<scene>.json an agent writes is validated and copied to
   ANSWER_PATH; invalid or empty answers are ignored.
4. done.txt is written last.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback
from pathlib import Path

from .session import BlackboardAgents

TACTIC_RE = re.compile(r"^TA\d{4}$")
EMPTY = {"ta_physical_ids": {}, "physical_id_set": []}

ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "").strip()
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "").strip()
try:
    _models = json.loads(os.environ.get("OPENAI_MODEL", "[]").strip() or "[]")
except json.JSONDecodeError:
    _models = os.environ.get("OPENAI_MODEL", "").strip()
OPENAI_MODEL = _models if isinstance(_models, list) else ([_models] if _models else [])


def _env_float(name, default):
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _write(path: Path, prediction: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(prediction, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _discover(root: Path):
    out = []
    for index_path in sorted(root.glob("*/Label_Index.json")):
        data_dir = index_path.parent / "data"
        if index_path.is_file() and data_dir.is_dir():
            out.append((index_path.parent.name, index_path, data_dir))
    return out


# ----------------------------------------------------------------- sync
class AnswerSync:
    """Validate agent answers and copy them to ANSWER_PATH."""

    def __init__(self, answer_root: Path, scenarios, max_ids=400):
        self.answer_root = answer_root
        self.index_paths = {name: index_path for name, index_path, _ in scenarios}
        self.max_ids = max_ids
        self.seen = {}

    def __call__(self, scene: str, path: Path):
        if scene not in self.index_paths or not path.exists():
            return
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return
        key = str(path)                 # several runs per scene write different files
        if self.seen.get(key) == mtime:
            return
        self.seen[key] = mtime
        try:
            self._sync_one(scene, path)
        except Exception:
            print(f"[sync] {scene} rejected: {traceback.format_exc(limit=1)}", file=sys.stderr)

    def _sync_one(self, scene, path):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        ids = doc.get("physical_id_set")
        ta = doc.get("ta_physical_ids")
        if not isinstance(ids, list) or not isinstance(ta, dict):
            raise ValueError("bad field types")
        valid = set(json.loads(Path(self.index_paths[scene]).read_text(encoding="utf-8")))
        clean_ids, seen = [], set()
        for i in ids:
            if isinstance(i, str) and i in valid and i not in seen:
                seen.add(i)
                clean_ids.append(i)
        clean_ta = {}
        for tactic, vals in ta.items():
            if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
                continue
            seq = [v for v in (vals if isinstance(vals, list) else [vals])
                   if isinstance(v, str) and v in valid]
            if seq:
                clean_ta[tactic] = seq
        del valid
        if not clean_ids:
            print(f"[sync] {scene}: empty answer ignored", file=sys.stderr)
            return
        if len(clean_ids) > self.max_ids:
            print(f"[sync] {scene}: {len(clean_ids)} ids exceeds {self.max_ids}; ignored",
                  file=sys.stderr)
            return
        _write(self.answer_root / scene / "predict.json",
               {"ta_physical_ids": clean_ta, "physical_id_set": clean_ids})
        print(f"[sync] {scene}: agent answer ids={len(clean_ids)} tactics={sorted(clean_ta)}",
              file=sys.stderr)


# ----------------------------------------------------------------- main
def _done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def main() -> int:
    if not ANSWER_PATH:
        print("[runner] ANSWER_PATH not set", file=sys.stderr)
        return 1
    answer_root = Path(ANSWER_PATH)
    started = time.time()
    try:
        data_root = Path(DATA_PATH) if DATA_PATH else None
        if not data_root or not data_root.is_dir():
            print(f"[runner] bad DATA_PATH {DATA_PATH!r}", file=sys.stderr)
            _done(answer_root)
            return 1
        scenarios = _discover(data_root)
        print(f"[runner] scenarios={len(scenarios)}", file=sys.stderr)
        answer_root.mkdir(parents=True, exist_ok=True)
        # every scene starts with an empty answer; only agent answers count
        for name, _i, _d in scenarios:
            target = answer_root / name / "predict.json"
            if not target.exists():
                _write(target, dict(EMPTY))

        if os.environ.get("USE_PI", "1") != "0" and OPENAI_BASE_URL and OPENAI_API_KEY and OPENAI_MODEL:
            deadline = started + _env_float("PI_DEADLINE_MIN", 52.0) * 60
            sync = AnswerSync(answer_root, scenarios)
            agents = BlackboardAgents(OPENAI_BASE_URL, OPENAI_API_KEY, OPENAI_MODEL,
                                      budget_yuan=_env_float("LLM_BUDGET_YUAN", 1e9),   # no self-imposed money limit
                                      deadline=deadline,
                                      workers=int(_env_float("PI_WORKERS", 4 if len(scenarios) <= 5 else 7)),
                                      on_answer=sync)
            if agents.available():
                try:
                    agents.prepare(len(scenarios))
                    agents.run(scenarios)
                except Exception:
                    print(f"[runner] agents crashed\n{traceback.format_exc()}",
                          file=sys.stderr)
                finally:
                    agents.cleanup()
                print(f"[runner] agent cost≈{agents.cost:.3f} yuan messages={agents.messages}",
                      file=sys.stderr)
            else:
                print("[runner] pi unavailable; empty answers", file=sys.stderr)
        _done(answer_root)
        return 0
    except Exception:
        print(traceback.format_exc(), file=sys.stderr)
        try:
            _done(answer_root)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
