"""Per-scene Pi agents that share a blackboard: two independent explorers + one judge.

Every scene is worked three times, each time by a FRESH Pi session:

  pass A  explorer A hunts from scratch             -> its answer is synced as it writes
  pass B  explorer B hunts from scratch, without    -> after the pass, A ∪ B is synced as
          seeing A's answer, notes or rules            the fallback answer
  pass J  a judge gets both answers plus a program- -> edits a pre-seeded copy of A ∪ B;
          made comparison and decides                  its answer is synced as it writes

All scenes finish a pass before the next pass starts, so whenever money or time
runs out every scene still holds its best answer so far.

Knowledge flows between scenes through files: each run gets a private snapshot of
the blackboard and shared tools (explorer B never sees its own scene's entries),
and what it leaves behind (notes.md, new tools) is merged back afterwards.

Outside constraints: per-run time caps that keep later passes funded, a cost log
(cache hits priced at CACHE_PRICE_RATIO), a watchdog for stuck tool commands, and
answer validation/sync handled by the caller.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROVIDER_ID = "contest"
WS_ASSETS = Path(__file__).resolve().parent / "workspace"

# 元 / 百万 token (input, output) – official contest price table
PRICES = (
    (("deepseek-v4.1-flash", "deepseek-v4-1-flash", "deepseek-flash"), (2.0, 8.0)),
    (("deepseek-v4-pro",), (9.0, 27.0)),
    (("glm-5.3-flash",), (0.8, 2.8)),
    (("glm-5.3",), (8.0, 28.0)),
    (("hy4-flash",), (0.5, 2.0)),
    (("hy4",), (6.0, 18.0)),
)
MODEL_PREFERENCE = ("deepseek-v4.1-flash", "deepseek-v4-1-flash", "deepseek-flash",
                    "glm-5.3-flash", "hy4-flash", "deepseek-v4-pro", "hy4", "glm-5.3")
# DeepSeek explorers think at "high": locally it scored better than "medium" and every run
# still finished well inside its time cap (max 247 s of 330 s).
THINKING = (("deepseek", "high"), ("glm", "low"), ("hy4", "low"))
# the judge makes the hardest calls (which chain, which record, which tactic): think harder.
# Only DeepSeek is raised; other models keep their explorer level.
JUDGE_THINKING = (("deepseek", "high"),)

SYSTEM_PROMPT = (
    "你是资深威胁狩猎分析员，在一个只读日志工作区里完成一个场景的 APT 攻击链取证。"
    "任务说明在 TASK.md，务必先完整阅读并严格遵守其中的预算、输出格式与红线。"
    "开工前先读 shared/BLACKBOARD.md（前面场景留下的经验）。"
    "按倒三角工作：自己写宽规则 → 用 hunt.py 跑、只看统计摘要 → 按需抽读一部分 → 收紧或补规则 → 落答案。"
    "原始日志永远不要直接打印进上下文。"
)

try:
    CACHE_RATIO = min(1.0, max(0.0, float(os.environ.get("CACHE_PRICE_RATIO", "0.1"))))
except ValueError:
    CACHE_RATIO = 0.1
# role, nominal minutes per run, and the money shown to the agent for this run
PASSES = (
    {"role": "A", "minutes": 5.5, "money": 0.40},
    {"role": "B", "minutes": 5.5, "money": 0.40},
    {"role": "J", "minutes": 7.0, "money": 0.50},
)
MIN_RUN_MINUTES = 1.5      # never start a run with less time than this
MAX_IDS = 400              # same cap the answer sync applies
TOOL_FILE_LIMIT = 200_000  # bytes; larger files written to shared/tools are not shared

BLACKBOARD_CAP = 10000     # characters kept in the shared blackboard (21 scenes x ~400)
NOTE_CAP = 400             # characters taken from one scene's notes.md


def price_for(model: str):
    m = (model or "").lower()
    for prefixes, price in PRICES:
        if any(m.startswith(p) for p in prefixes):
            return price
    return (2.0, 8.0)


def pick_model(models):
    names = [str(x).strip() for x in (models or []) if str(x).strip()]
    for pref in MODEL_PREFERENCE:
        for name in names:
            if name.lower().startswith(pref):
                return name
    return names[0] if names else None


def thinking_for(model):
    m = (model or "").lower()
    for prefix, level in THINKING:
        if m.startswith(prefix):
            return level
    return "off"


def explorer_thinking_for(model):
    override = os.environ.get("EXPLORER_THINKING", "").strip().lower()
    return override or thinking_for(model)


def judge_thinking_for(model):
    override = os.environ.get("JUDGE_THINKING", "").strip().lower()
    if override:
        return override
    m = (model or "").lower()
    for prefix, level in JUDGE_THINKING:
        if m.startswith(prefix):
            return level
    return thinking_for(model)


def _answer_state(path, max_ids=MAX_IDS):
    """Cheap schema check of an answer file: ok / warn / invalid / missing."""
    p = Path(path)
    if not p.exists():
        return "missing", []
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return "invalid", [f"unreadable: {exc}"]
    if not isinstance(doc, dict) or set(doc) != {"ta_physical_ids", "physical_id_set"}:
        return "invalid", ["top-level keys"]
    ids, ta = doc.get("physical_id_set"), doc.get("ta_physical_ids")
    if not isinstance(ids, list) or not isinstance(ta, dict):
        return "invalid", ["types"]
    idset = {i for i in ids if isinstance(i, str) and i.strip()}
    if not idset or len(idset) > max_ids:
        return "invalid", ["ids"]
    for tactic, values in ta.items():
        if not isinstance(tactic, str) or not re.fullmatch(r"TA\d{4}", tactic):
            return "invalid", ["tactic key"]
        seq = values if isinstance(values, list) else [values]
        if not seq or any(not isinstance(v, str) or not v.strip() for v in seq):
            return "invalid", ["tactic values"]
    return "ok", []


def plan_write_phase(stop, state, minutes, write_min, left_minutes, missing=False):
    """Decide whether the forced "stop collecting, write now" pass runs.

    stop:          why the collection pass ended (None = it finished on its own)
    state:         _answer_state() of the answer file after collection
    minutes:       this run's own budget (already scaled by the scheduler)
    write_min:     configured write budget (PI_WRITE_MIN)
    left_minutes:  time left before the global deadline
    missing:       a required note (candidates.md / verdict.md) was never written

    Returns (run_write, budget_minutes, reason).
    """
    if write_min <= 0:
        return False, 0.0, "disabled"
    if not missing and stop is None and state in ("ok", "warn"):
        return False, 0.0, "answer already valid"
    budget = min(write_min, max(0.0, minutes - 0.5))
    if budget < 0.3:          # less than ~18 seconds is not a usable write pass
        return False, 0.0, "no budget"
    if left_minutes < 0.6:
        return False, 0.0, "no time left"
    return True, min(budget, left_minutes), "forced" if not missing else "forced (missing note)"


def settle_write_phase(path, backup):
    """After the forced write: keep the new answer if valid, else restore the backup.

    Returns (state_after, restored).
    """
    state, _ = _answer_state(path)
    if state in ("ok", "warn"):
        if backup is not None and Path(backup).exists():
            Path(backup).unlink()
        return state, False
    if backup is not None and Path(backup).exists():
        shutil.copy2(backup, path)
        Path(backup).unlink()
        return state, True
    return state, False


def find_opencode():
    for cand in (os.environ.get("OPENCODE_BIN"), shutil.which("opencode"), "/usr/local/bin/opencode"):
        if cand and Path(cand).exists():
            return cand
    return None


# ----------------------------------------------------------------- watchdog
def _parse_etime(text):
    """ps etime ([[dd-]hh:]mm:ss) -> seconds."""
    days = 0
    if "-" in text:
        d, text = text.split("-", 1)
        days = int(d)
    parts = [int(x) for x in text.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, s = parts
    return days * 86400 + h * 3600 + m * 60 + s


def process_table():
    """{pid: (ppid, elapsed_seconds)} for all processes (Linux /proc, else ps)."""
    table = {}
    proc = Path("/proc")
    if (proc / "self" / "stat").exists():
        try:
            clk = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
            uptime = float((proc / "uptime").read_text().split()[0])
            for d in proc.iterdir():
                if not d.name.isdigit():
                    continue
                try:
                    stat = (d / "stat").read_text()
                except OSError:
                    continue
                rest = stat[stat.rfind(")") + 2:].split()
                table[int(d.name)] = (int(rest[1]), max(0.0, uptime - int(rest[19]) / clk))
            return table
        except Exception:
            table = {}
    try:
        out = subprocess.run(["ps", "-axo", "pid=,ppid=,etime="], capture_output=True,
                             text=True, timeout=10).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3:
                table[int(parts[0])] = (int(parts[1]), float(_parse_etime(parts[2])))
    except Exception:
        pass
    return table


def kill_stuck_tools(agent_pid, limit_seconds):
    """Kill tool commands (direct children of the agent) running longer than the limit."""
    table = process_table()
    children = {}
    for pid, (ppid, _el) in table.items():
        children.setdefault(ppid, []).append(pid)

    def subtree(root):
        out, stack = [], [root]
        while stack:
            p = stack.pop()
            out.append(p)
            stack.extend(children.get(p, []))
        return out

    killed = 0
    for tool_pid in children.get(agent_pid, []):
        elapsed = table.get(tool_pid, (0, 0.0))[1]
        if elapsed <= limit_seconds:
            continue
        for p in reversed(subtree(tool_pid)):
            try:
                os.kill(p, signal.SIGKILL)
            except Exception:
                pass
        killed += 1
        print(f"[agent] watchdog killed tool command pid={tool_pid} after {elapsed:.0f}s",
              file=sys.stderr)
    return killed


def _kill_group(proc):
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


# ----------------------------------------------------------------- answer helpers
def _ids_of(doc):
    ids = (doc or {}).get("physical_id_set")
    return [i for i in ids if isinstance(i, str) and i.strip()] if isinstance(ids, list) else []


def _ta_of(doc):
    ta = (doc or {}).get("ta_physical_ids")
    out = {}
    if isinstance(ta, dict):
        for t, vals in ta.items():
            seq = vals if isinstance(vals, list) else [vals]
            seq = [v for v in seq if isinstance(v, str) and v.strip()]
            if isinstance(t, str) and seq:
                out[t] = seq
    return out


def union_answer(a, b):
    """Union physical evidence without displacing A's scored tactic window."""
    ids = list(dict.fromkeys(_ids_of(a) + _ids_of(b)))
    ta_a, ta_b = _ta_of(a), _ta_of(b)
    ta = {}
    for t in sorted(set(ta_a) | set(ta_b)):
        la, lb = ta_a.get(t, []), ta_b.get(t, [])
        # Rank is meaningful: tail agreement cannot promote unscored candidates.
        # The judge still receives both complete drafts to resolve disagreements.
        ta[t] = list(dict.fromkeys(la[:3] + lb[:3]))[:3]
    return {"ta_physical_ids": ta, "physical_id_set": ids}


def _tactic_comparison(a, b, fallback):
    ta_a, ta_b, ta_f = _ta_of(a), _ta_of(b), _ta_of(fallback)
    lines = [
        "## 战术候选交接",
        "",
        "物理记录取并集，战术不做交替排序：保留 A 原前三窗口，B 原前三仅补空位。",
        "这只保护已提交候选，不代表 A 的判断更准确。下表按实际保底答案展示；"
        "未进入前三的分歧要读记录核实，完整候选仍在两份 draft 中。",
        "",
        "| 战术 | A 原前三 | B 原前三 | 当前保底前三 | 未入保底的原前三 |",
        "|---|---|---|---|---|",
    ]
    for tactic in sorted(set(ta_a) | set(ta_b) | set(ta_f)):
        la, lb, lf = (ta.get(tactic, [])[:3] for ta in (ta_a, ta_b, ta_f))
        omitted = list(dict.fromkeys(x for x in la + lb if x not in lf))
        columns = [", ".join(values) or "-" for values in (la, lb, lf, omitted)]
        lines.append(f"| {tactic} | " + " | ".join(columns) + " |")
    lines.append("")
    return lines


def _host_of(filepath):
    parts = filepath.split("/")
    return parts[1].split(".")[0] if len(parts) > 1 else filepath


def compare_report(scene, a, b, index, fallback=None):
    """Program-made A/B comparison for the judge (uses only Label_Index, no log reading)."""
    fallback = union_answer(a, b) if fallback is None else fallback
    va = [i for i in _ids_of(a) if i in index]
    vb = [i for i in _ids_of(b) if i in index]
    sa, sb = set(va), set(vb)
    both = sa & sb
    lines = [f"# 场景 {scene}：两位分析员的答案对比（程序生成）", ""]
    if not va or not vb:
        lines.append(f"只有一份可用答案（A {len(va)} 条，B {len(vb)} 条）：按单份草稿复核。")
        lines.extend(["", *_tactic_comparison(a, b, fallback)])
        return "\n".join(lines) + "\n"
    jac = len(both) / max(1, len(sa | sb))
    lines += [
        f"- A：{len(va)} 条，战术 {sorted(_ta_of(a))}",
        f"- B：{len(vb)} 条，战术 {sorted(_ta_of(b))}",
        f"- 共同记录 {len(both)} 条（占 A {len(both) / len(sa):.0%}，占 B {len(both) / len(sb):.0%}，"
        f"Jaccard {jac:.2f}）",
        "",
        "| 主机 | 只在 A | 共同 | 只在 B |",
        "|---|---|---|---|",
    ]
    rows = {}
    for group, ids in (("a", sa - both), ("both", both), ("b", sb - both)):
        for i in ids:
            h = _host_of(index[i]["filepath"])
            rows.setdefault(h, {"a": 0, "both": 0, "b": 0})[group] += 1
    for h, c in sorted(rows.items(), key=lambda kv: -sum(kv[1].values())):
        lines.append(f"| {h} | {c['a']} | {c['both']} | {c['b']} |")
    lines.append("")
    if jac >= 0.5:
        lines.append("提示：重合度高，两人大概率追的是同一条攻击链——合并、去误报、补齐多源重复和登录记录。")
    elif jac >= 0.15:
        lines.append("提示：部分重合——共同部分多半是主干；只在一方的记录逐类核实（可能是另一方漏收，也可能是误报）。")
    else:
        lines.append("提示：物理 ID 几乎不重合，但不能据此判定是不同攻击链；"
                     "同一动作的不同日志源也有不同 ID。先核对主机、时间、进程实例和行为，"
                     "确认不同链后再按判别表裁决。")
    lines.extend(["", *_tactic_comparison(a, b, fallback)])
    return "\n".join(lines) + "\n"


_NOTE_KEYS = ("攻击", "有效", "诱饵", "教训")


def _compact_notes(notes, cap=NOTE_CAP):
    """Fit notes into `cap` characters while keeping every one of the 4 summary lines.

    A plain head cut would keep only the first (usually longest) line and drop the
    decoy/lesson lines, which are the most useful ones for later scenes."""
    notes = (notes or "").strip()
    if len(notes) <= cap:
        return notes
    lines = [l.strip() for l in notes.splitlines() if l.strip()]
    keyed = [l for l in lines if l.lstrip("-*# ").startswith(_NOTE_KEYS)]
    lines = (keyed or lines)[:4]
    share = max(40, cap // max(1, len(lines)) - 1)
    out = "\n".join(l if len(l) <= share else l[:share - 1] + "…" for l in lines)
    return out[:cap]


# ----------------------------------------------------------------- orchestration
class BlackboardAgents:
    def __init__(self, base_url, api_key, models, budget_yuan, deadline,
                 workers=3, tool_timeout=150.0, on_answer=None):
        self.base_url = (base_url or "").strip().rstrip("/")
        if self.base_url and "/v1" not in self.base_url:
            self.base_url += "/v1"
        self.api_key = (api_key or "").strip()
        self.model = pick_model(models)
        self.thinking = thinking_for(self.model)
        self.judge_thinking = judge_thinking_for(self.model)
        self.explorer_thinking = explorer_thinking_for(self.model)
        self.budget = budget_yuan
        self.deadline = deadline
        self.workers = max(1, workers)
        self.tool_timeout = tool_timeout
        self.on_answer = on_answer
        self.agent_bin = find_opencode()
        self.cost = 0.0
        self.tokens_in = 0
        self.tokens_cache = 0
        self.tokens_out = 0
        self.messages = 0
        self._lock = threading.Lock()
        self._bb_lock = threading.Lock()
        self.root = None
        self.shared = None
        self.n_scenes = 0
        self.limit_yuan = 3.0
        self.board = {}            # scene -> latest 4-line summary (insertion order = recency)
        self.tool_owner = {}       # shared tool file name -> scene that wrote it
        self.drafts = {}           # (scene, role) -> latest non-empty answer of that run
        self.fallback = {}         # scene -> answer synced after pass B (A ∪ B, or A, or B)
        self.reports = {}          # scene -> A/B comparison text for the judge
        self.results = {}

    def available(self):
        return bool(self.agent_bin and self.base_url and self.api_key and self.model)

    # ------------------------------------------------------------ shared state
    def prepare(self, n_scenes):
        self.root = Path(tempfile.mkdtemp(prefix="pyrapi-"))
        self.shared = self.root / "shared"
        (self.shared / "tools").mkdir(parents=True)
        self.n_scenes = n_scenes
        # platform limit: A board (3 scenes) 3 yuan, B board (21 scenes) 20 yuan
        try:
            self.limit_yuan = float(os.environ.get("PLATFORM_LIMIT_YUAN", "") or (3.0 if n_scenes <= 5 else 20.0))
        except ValueError:
            self.limit_yuan = 3.0 if n_scenes <= 5 else 20.0
        self._write_global_board()

    def _board_text(self, exclude=None):
        entries = [(s, n) for s, n in self.board.items() if s != exclude]
        if not entries:
            return ("# 黑板（前面场景留下的经验）\n\n暂无记录。"
                    "请在 notes.md 里留下对后续场景有用的经验。\n")
        header = "# 黑板（前面场景留下的经验）\n\n"
        kept, size = [], len(header)
        for s, n in reversed(entries):              # newest first, until the cap
            block = f"## {s}\n{n}\n\n"
            if size + len(block) > BLACKBOARD_CAP:
                header = "# 黑板（前面场景留下的经验，较早的记录已滚动删除）\n\n"
                break
            kept.append(block)
            size += len(block)
        return header + "".join(reversed(kept))

    def _write_global_board(self):
        (self.shared / "BLACKBOARD.md").write_text(self._board_text(), encoding="utf-8")

    def _append_blackboard(self, scene, notes):
        notes = _compact_notes(notes)
        if not notes:
            return
        with self._bb_lock:
            self.board.pop(scene, None)              # a later run supersedes the earlier summary
            self.board[scene] = notes
            self._write_global_board()

    def _shared_view(self, ws, scene, role):
        """Private snapshot of blackboard + tools; explorer B never sees its own scene's."""
        view = ws / "shared"
        (view / "tools").mkdir(parents=True)
        with self._bb_lock:
            text = self._board_text(exclude=scene if role == "B" else None)
            owners = dict(self.tool_owner)
        (view / "BLACKBOARD.md").write_text(text, encoding="utf-8")
        snapshot = {}
        for fname, owner in owners.items():
            if role == "B" and owner == scene:
                continue
            src = self.shared / "tools" / fname
            if src.is_file():
                data = src.read_bytes()
                (view / "tools" / fname).write_bytes(data)
                snapshot[fname] = data
        return snapshot

    def _harvest_tools(self, ws, scene, snapshot):
        """Merge tools a run created or changed back into the global shared/tools."""
        tools = ws / "shared" / "tools"
        if not tools.is_dir():
            return
        for f in sorted(tools.iterdir()):
            try:
                if not f.is_file() or f.name.startswith(".") or f.stat().st_size > TOOL_FILE_LIMIT:
                    continue
                data = f.read_bytes()
            except OSError:
                continue
            if snapshot.get(f.name) == data:
                continue
            with self._bb_lock:
                name = f.name
                dst = self.shared / "tools" / name
                if dst.exists() and dst.read_bytes() != data:
                    slug = re.sub(r"[^A-Za-z0-9_.-]", "-", scene)
                    name = f"{f.stem}_{slug}{f.suffix}"
                    dst = self.shared / "tools" / name
                dst.write_bytes(data)
                self.tool_owner[name] = scene

    # ------------------------------------------------------------ time
    def _pass_minutes(self, i, n_scenes):
        """Nominal minutes for one run of pass i, scaled so the remaining passes still fit."""
        rounds = math.ceil(n_scenes / float(self.workers))
        need = sum(p["minutes"] for p in PASSES[i:]) * rounds
        left = (self.deadline - time.time()) / 60.0 - 0.5
        if need <= 0 or left <= 0:
            return 0.0
        minutes = PASSES[i]["minutes"] * min(1.0, left / need)
        if i == 0 and minutes < MIN_RUN_MINUTES:
            # pass A is the only source of answers: never give it up to fund later passes
            minutes = min(PASSES[0]["minutes"], left / rounds)
        return minutes

    # ------------------------------------------------------------ one run
    def _workspace(self, name, role, index_path, data_dir):
        slug = re.sub(r"[^A-Za-z0-9_.-]", "-", name)
        ws = self.root / f"ws-{slug}-{role}"
        shutil.rmtree(ws, ignore_errors=True)
        (ws / "scenes" / name).mkdir(parents=True)
        (ws / "scenes" / name / "Label_Index.json").symlink_to(Path(index_path).resolve())
        (ws / "scenes" / name / "data").symlink_to(Path(data_dir).resolve())
        for fname in ("FIELDS.md", "logkit.py", "check.py", "hunt.py", "complete.py", "answer.py"):
            shutil.copy(WS_ASSETS / fname, ws / fname)
        (ws / "answers").mkdir()
        (ws / "work").mkdir()
        if role == "J":
            a, b = self.drafts.get((name, "A")), self.drafts.get((name, "B"))
            for tag, doc in (("a", a), ("b", b)):
                if doc:
                    (ws / f"draft_{tag}.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1),
                                                          encoding="utf-8")
                rules = self.root / f"ws-{slug}-{tag.upper()}" / "work" / "rules"
                if rules.is_dir():
                    shutil.copytree(rules, ws / "work" / f"rules_{tag}")
                candidates = self.root / f"ws-{slug}-{tag.upper()}" / "work" / "candidates.md"
                if candidates.is_file():
                    shutil.copy2(candidates, ws / f"candidates_{tag}.md")
            (ws / "compare.md").write_text(self.reports.get(name, ""), encoding="utf-8")
            seed = self.fallback.get(name)
            if seed:
                # the judge edits a copy of the fallback, so an interrupted judge never loses it
                (ws / "answers" / f"{name}.json").write_text(json.dumps(seed, ensure_ascii=False, indent=1),
                                                             encoding="utf-8")
        agent_dir = ws / ".agent"
        agent_dir.mkdir()
        warm = Path(os.environ.get("OPENCODE_PREWARMED_HOME", "/opt/opencode-home"))
        if warm.is_dir():
            # no network in the contest container: reuse the provider packages/ripgrep baked at build
            for sub in (".config", ".cache"):
                src = warm / sub
                if src.is_dir():
                    shutil.copytree(src, agent_dir / sub, symlinks=True, dirs_exist_ok=True)
        return ws, agent_dir

    def _agent_config(self):
        """opencode config injected through OPENCODE_CONFIG_CONTENT (no file, no hardcoded host)."""
        return {
            "$schema": "https://opencode.ai/config.json",
            "provider": {PROVIDER_ID: {
                "npm": "@ai-sdk/openai-compatible", "name": "Contest Gateway",
                "options": {"baseURL": self.base_url, "apiKey": self.api_key},
                "models": {self.model: {"name": self.model}},
            }},
            "autoupdate": False,
        }

    def _render(self, name, minutes, money, template, judge=False):
        pin, pout = price_for(self.model)
        facts = {
            "SCENE": name,
            "MINUTES": f"{minutes:.0f}",
            "CAP": f"{money:.2f}",
            "MODEL": self.model,
            "PRICE_IN": f"{pin:g}",
            "PRICE_OUT": f"{pout:g}",
            "NSCENES": str(self.n_scenes),
            "LIMIT": f"{self.limit_yuan:g}",
            "EXTRA": ("你是本场景的裁决人，时间比探索轮更充裕，请把每一项都核实到位"
                      if judge else
                      "本轮时间较短：先锁定攻击链、写出完整的第一版答案，再用剩余时间查漏"),
        }
        text = (WS_ASSETS / template).read_text(encoding="utf-8")
        for key, value in facts.items():
            text = text.replace("{" + key + "}", str(value))
        return text

    def _prompt(self, name, role, minutes, has_drafts):
        budget = (f"本次最多 {minutes:.0f} 分钟（超出会被强制终止）；"
                  f"全部 {self.n_scenes} 个场景共用 {self.limit_yuan:g} 元。")
        explore = ("先读 TASK.md 和 shared/BLACKBOARD.md。没有任何参考答案：先跑 hunt.py novel，按倒三角锁定攻击链后"
                   "立刻用 answer.py 清单构建第一版答案（用 check.py 校验）并写 notes.md，再用剩余时间查漏改进；"
                   "最后一次合法写入就是最终答案。")
        if role == "A":
            return f"请完成场景 {name}：" + budget + explore
        if role == "B":
            return (f"请完成场景 {name}：" + budget + explore +
                    "跑完 novel 后，先按覆盖清单把进程树、登录与会话、外联三个维度各跑一条聚合键规则看长尾，"
                    "列出至少 2 条候选链用判别表比较，再决定攻击链。")
        if not has_drafts:
            return f"请完成场景 {name}（前两轮没有产出可用答案）：" + budget + explore
        return (f"请裁决场景 {name}：先读 TASK.md、JUDGE.md、compare.md、candidates_a.md、"
                f"candidates_b.md、shared/BLACKBOARD.md。"
                f"draft_a.json / draft_b.json 是两位分析员互不知情、各自独立给出的答案（没有标准答案）；"
                f"answers/{name}.json 里已放好物理并集与保底战术前三。按 JUDGE.md 核实、取舍，"
                f"用 answer.py 清单明确增删（每次写入都必须是完整答案，check.py 校验），"
                f"最后把 notes.md 整体重写成 4 行。" + budget)

    def _consume(self, stream, run_cost):
        pin_price, pout_price = price_for(self.model)
        for raw in iter(stream.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue
            part = ev.get("part") or {}
            etype = ev.get("type") or part.get("type")
            if etype == "text":
                text = str(part.get("text") or "")
                if text.startswith("API Error"):
                    self.last_error = text
                continue
            if etype != "step_finish":
                continue
            log = part.get("tokens") or {}
            cache = int((log.get("cache") or {}).get("read") or 0)
            tin = int(log.get("input") or 0) + cache
            tout = int(log.get("output") or 0) + int(log.get("reasoning") or 0)
            # cache hits are billed at CACHE_PRICE_RATIO x the input price (DeepSeek-style ~0.1)
            c = ((tin - cache) * pin_price + cache * pin_price * CACHE_RATIO
                 + tout * pout_price) / 1_000_000.0
            with self._lock:
                self.tokens_in += tin
                self.tokens_cache += cache
                self.tokens_out += tout
                self.messages += 1
                self.cost += c
                run_cost[0] += c
                run_cost[1] += 1
                run_cost[2] += tin
                run_cost[3] += cache

    def run_scene(self, name, index_path, data_dir, role, money, minutes):
        tag = f"{name}/{role}"
        left = (self.deadline - time.time()) / 60.0
        minutes = min(minutes, left - 0.25)
        if minutes < MIN_RUN_MINUTES:
            print(f"[agent] {tag}: skipped (minutes left {left:.1f})", file=sys.stderr)
            self.results[tag] = {"stopped": "skipped"}
            return None
        run_cost = [0.0, 0, 0, 0]   # yuan, messages, input tokens, cache-hit tokens
        ws, agent_dir = self._workspace(name, role, index_path, data_dir)
        snapshot = self._shared_view(ws, name, role)
        has_drafts = role == "J" and ((ws / "draft_a.json").exists() or (ws / "draft_b.json").exists())
        (ws / "TASK.md").write_text(self._render(name, minutes, money, "TASK.md", judge=has_drafts),
                                    encoding="utf-8")
        if has_drafts:
            (ws / "JUDGE.md").write_text(self._render(name, minutes, money, "JUDGE.md", judge=True),
                                         encoding="utf-8")
        env = dict(os.environ)
        env.pop("ANSWER_PATH", None)
        env.pop("DATA_PATH", None)
        env["HOME"] = str(agent_dir)
        env["PYRAPI_WS"] = str(ws)
        env["OPENAI_API_KEY"] = self.api_key
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(self._agent_config(), ensure_ascii=False)
        env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
        thinking = self.judge_thinking if has_drafts else self.explorer_thinking
        prompt = SYSTEM_PROMPT + "\n\n" + self._prompt(name, role, minutes, has_drafts)
        cmd = [self.agent_bin, "run", "--format", "json", "--auto",
               "-m", f"{PROVIDER_ID}/{self.model}", prompt]
        t0 = time.time()
        answer = ws / "answers" / f"{name}.json"
        # explorer A and the judge publish as they go; explorer B only feeds the fallback,
        # so a weaker B can never overwrite A on its own
        live = role in ("A", "J")

        def sync():
            if live and self.on_answer:
                self.on_answer(name, answer)

        def _session_run(run_cmd, deadline):
            """Spawn the agent, stream its events, kill it at the deadline."""
            proc = subprocess.Popen(run_cmd, cwd=str(ws), env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    start_new_session=True)
            reader = threading.Thread(target=self._consume, args=(proc.stdout, run_cost), daemon=True)
            reader.start()
            why = None
            tick = 0
            while proc.poll() is None:
                time.sleep(1.0)
                tick += 1
                if tick % 5 == 0:
                    kill_stuck_tools(proc.pid, self.tool_timeout)
                    sync()
                if time.time() > deadline:
                    why = "time"
                elif self.cost >= self.budget:
                    why = "total budget"
                if why:
                    _kill_group(proc)
                    break
            proc.wait()
            reader.join(timeout=5)
            return why

        write_min = float(os.environ.get("PI_WRITE_MIN", "1.5"))
        write_budget = min(write_min, max(0.0, minutes - 0.5)) if write_min > 0 else 0.0
        collect_deadline = min(self.deadline, t0 + max(0.5, minutes - write_budget) * 60.0)
        stop = _session_run(cmd, collect_deadline)
        if write_min > 0:
            state, _why = _answer_state(answer)
            required_missing = (
                not (ws / "work" / "verdict.md").exists() if role == "J"
                else not (ws / "work" / "candidates.md").exists()
            )
            run_write, write_budget, reason = plan_write_phase(
                stop, state, minutes, write_min, (self.deadline - time.time()) / 60.0,
                missing=required_missing)
            if not run_write:
                print(f"[agent] {tag} write phase skipped: {reason}", file=sys.stderr)
            else:
                backup = None
                if state in ("ok", "warn"):
                    backup = answer.with_suffix(".json.bak")
                    shutil.copy2(answer, backup)
                write_prompt = (f"时间到，停止收集，不要再调查。现在一次性写完（多个文件可以并行写）："
                                f"1) answers/{name}.json：用 notes.md、work/candidates.md、work/hits 构建，"
                                f"用 answer.py 清单写入并 check.py 校验；"
                                f"2) work/candidates.md：给每个战术补上「标签理由」（行为是什么 → 为什么属于该战术）"
                                f"和「证据理由」（为什么选这条记录 → 记录里哪个字段体现该行为），"
                                f"写不出理由的战术从答案里删掉；"
                                f"3) notes.md：重写成 4 行摘要（攻击/有效/诱饵/教训）。"
                                + ("4) work/verdict.md：写清 A/B 谁对谁错、各自的理由，"
                                   "以及你最终保留/删除了哪些记录和战术。" if role == "J" else "")
                                + "没有把握的记录不要硬凑。写完立即结束。")
                write_cmd = [self.agent_bin, "run", "--format", "json", "--auto", "--continue",
                             "-m", f"{PROVIDER_ID}/{self.model}", write_prompt]
                write_deadline = min(self.deadline, time.time() + write_budget * 60.0)
                stop = _session_run(write_cmd, write_deadline) or stop
                state_after, restored = settle_write_phase(answer, backup)
                if restored:
                    print(f"[agent] {tag} write phase invalid ({state_after}); restored previous answer",
                          file=sys.stderr)
                sync()
        sync()
        notes = ""
        try:
            notes = (ws / "notes.md").read_text(encoding="utf-8")
        except Exception:
            pass
        size = 0
        doc = None
        try:
            doc = json.loads(answer.read_text(encoding="utf-8"))
            if _ids_of(doc):
                size = len(_ids_of(doc))
                with self._lock:
                    self.drafts[(name, role)] = doc
        except Exception:
            pass
        if role == "J":
            seed = self.fallback.get(name) or {}
            seed_ids, cur_ids = set(_ids_of(seed)), set(_ids_of(doc or {}))
            added, removed = cur_ids - seed_ids, seed_ids - cur_ids
            seed_ta, cur_ta = sorted(_ta_of(seed)), sorted(_ta_of(doc or {}))
            if not added and not removed and seed_ta == cur_ta:
                print(f"[agent] {tag} J answer unchanged from seed (verdict not landed)", file=sys.stderr)
            else:
                print(f"[agent] {tag} J answer vs seed: +{len(added)} -{len(removed)} "
                      f"| tactics {seed_ta} -> {cur_ta}", file=sys.stderr)
        self._append_blackboard(name, notes)
        self._harvest_tools(ws, name, snapshot)
        shutil.rmtree(ws / "work" / "hits", ignore_errors=True)   # big; nobody needs them later
        info = {"seconds": round(time.time() - t0), "cost": round(run_cost[0], 4),
                "messages": run_cost[1], "input_tokens": run_cost[2],
                "cache_share": round(run_cost[3] / max(1, run_cost[2]), 3),
                "cap_min": round(minutes, 1), "thinking": thinking,
                "stopped": stop or "finished", "answer_ids": size, "notes_chars": len(notes)}
        print(f"[agent] {tag} {info}", file=sys.stderr)
        self.results[tag] = info
        return info

    # ------------------------------------------------------------ between B and J
    def _build_fallbacks(self, scenarios):
        """After pass B: publish A ∪ B (or whichever exists) and prepare the judge's comparison."""
        for name, index_path, _d in scenarios:
            a, b = self.drafts.get((name, "A")), self.drafts.get((name, "B"))
            if a and b:
                fb = union_answer(a, b)
                if len(_ids_of(fb)) > MAX_IDS:
                    fb = a
            else:
                fb = a or b
            try:
                index = json.loads(Path(index_path).read_text(encoding="utf-8"))
                self.reports[name] = compare_report(name, a, b, index, fallback=fb)
                del index
            except Exception as exc:
                self.reports[name] = f"# 对比生成失败：{exc}\n"
            if not fb:
                continue
            self.fallback[name] = fb
            path = self.root / "fallback" / f"{name}.json"
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(fb, ensure_ascii=False), encoding="utf-8")
            if self.on_answer:
                self.on_answer(name, path)
            print(f"[agent] {name}: fallback ids={len(_ids_of(fb))} "
                  f"(A={len(_ids_of(a))}, B={len(_ids_of(b))})", file=sys.stderr)

    def run(self, scenarios):
        for i, p in enumerate(PASSES):
            if p["role"] == "J":
                self._build_fallbacks(scenarios)
            minutes = self._pass_minutes(i, len(scenarios))
            if minutes < MIN_RUN_MINUTES:
                print(f"[agent] pass {p['role']}: skipped ({minutes:.1f} min per run)", file=sys.stderr)
                continue
            print(f"[agent] pass {p['role']}: {len(scenarios)} scenes, {minutes:.1f} min per run",
                  file=sys.stderr)

            def work(item, p=p, minutes=minutes):
                name, index_path, data_dir = item
                try:
                    return self.run_scene(name, index_path, data_dir, p["role"], p["money"], minutes)
                except Exception as exc:
                    print(f"[agent] {name}/{p['role']} crashed: {exc}", file=sys.stderr)
                    return None

            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                list(pool.map(work, scenarios))

    def cleanup(self):
        if self.root and not os.environ.get("PI_KEEP_WORK"):
            shutil.rmtree(self.root, ignore_errors=True)
        elif self.root:
            print(f"[session] work kept at {self.root}", file=sys.stderr)
