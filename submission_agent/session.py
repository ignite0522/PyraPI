"""Per-scene Pi agents that share a blackboard.

Each scene gets a FRESH Pi session (small, cheap context). Knowledge flows
between scenes through files instead of conversation history:

* shared/BLACKBOARD.md – curated notes from finished scenes (read-only for the
  agent, maintained by this module, size-capped);
* shared/tools/        – reusable scripts any scene may save and reuse;
* notes.md             – what the agent of the current scene wants future
  scenes to know; appended to the blackboard when the scene ends.

Outside constraints: a per-scene time cap (remaining time shared among pending
scenes), a cost log (cache hits priced at CACHE_PRICE_RATIO), a watchdog for
stuck tool commands, and answer validation/sync handled by the caller.
"""
from __future__ import annotations

import json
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
THINKING = (("deepseek", "medium"), ("glm", "low"), ("hy4", "low"))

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
# Two passes per scene: explore fast, then let a FRESH agent review its answer
# adversarially with the blackboard now holding every scene's lessons.
PASSES = (
    {"name": 1, "minutes": 7.0, "cap_frac": 0.55, "cap_max": 0.60},
    {"name": 2, "minutes": 8.0, "cap_frac": 0.85, "cap_max": 0.90},
)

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


def find_pi():
    for cand in (os.environ.get("PI_BIN"), shutil.which("pi"), "/usr/local/bin/pi"):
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
        self.budget = budget_yuan
        self.deadline = deadline
        self.workers = max(1, workers)
        self.tool_timeout = tool_timeout
        self.on_answer = on_answer
        self.pi_bin = find_pi()
        self.cost = 0.0
        self.tokens_in = 0
        self.tokens_cache = 0
        self.tokens_out = 0
        self.messages = 0
        self._lock = threading.Lock()
        self._bb_lock = threading.Lock()
        self.root = None
        self.shared = None
        self.pending = 0
        self.n_scenes = 0
        self.answers = {}          # scene -> latest valid answer (input of the next pass)
        self.pass_no = 1
        self.limit_yuan = 3.0
        self.results = {}

    def available(self):
        return bool(self.pi_bin and self.base_url and self.api_key and self.model)

    # ------------------------------------------------------------ shared state
    def prepare(self, n_scenes):
        self.root = Path(tempfile.mkdtemp(prefix="pyrapi-"))
        self.shared = self.root / "shared"
        (self.shared / "tools").mkdir(parents=True)
        (self.shared / "BLACKBOARD.md").write_text(
            "# 黑板（前面场景留下的经验）\n\n暂无记录：你是第一个场景。"
            "请在 notes.md 里留下对后续场景有用的经验。\n", encoding="utf-8")
        self.pending = n_scenes
        self.n_scenes = n_scenes
        # platform limit: A board (3 scenes) 3 yuan, B board (21 scenes) 20 yuan
        try:
            self.limit_yuan = float(os.environ.get("PLATFORM_LIMIT_YUAN", "") or (3.0 if n_scenes <= 5 else 20.0))
        except ValueError:
            self.limit_yuan = 3.0 if n_scenes <= 5 else 20.0

    def _append_blackboard(self, scene, notes, answer_size):
        notes = (notes or "").strip()
        if not notes:
            return
        if len(notes) > NOTE_CAP:
            notes = notes[:NOTE_CAP] + "…"
        entry = f"## {scene}\n{notes}\n"
        with self._bb_lock:
            path = self.shared / "BLACKBOARD.md"
            text = path.read_text(encoding="utf-8")
            if "暂无记录" in text:
                text = "# 黑板（前面场景留下的经验）\n\n"
            head = f"## {scene}\n"
            cut = text.find(head)
            if cut >= 0:                      # a later pass supersedes the earlier summary
                nxt = text.find("\n## ", cut + len(head))
                text = text[:cut] + (text[nxt + 1:] if nxt >= 0 else "")
            text = text + "\n" + entry
            if len(text) > BLACKBOARD_CAP:
                # keep the header and the most recent entries
                header = "# 黑板（前面场景留下的经验，较早的记录已滚动删除）\n\n"
                body = text[len(text) - (BLACKBOARD_CAP - len(header)):]
                cut = body.find("\n## ")
                text = header + (body[cut + 1:] if cut >= 0 else body)
            path.write_text(text, encoding="utf-8")

    def _pass_caps(self, scenes):
        """(money, minutes) for one scene inside the current pass."""
        money = min(PASSES[self.pass_no - 1]["cap_max"],
                    max(0.12, self.limit_yuan / max(1, self.n_scenes) * PASSES[self.pass_no - 1]["cap_frac"]))
        rounds = max(1.0, len(scenes) / float(self.workers))
        minutes = min(PASSES[self.pass_no - 1]["minutes"],
                      max(0.0, (self.deadline - time.time()) / 60.0 / rounds))
        return money, minutes

    # ------------------------------------------------------------ one scene
    def _workspace(self, name, index_path, data_dir, draft=None):
        ws = self.root / f"ws-{re.sub(r'[^A-Za-z0-9_.-]', '-', name)}"
        prev_rules = None
        if ws.exists():                      # second pass: fresh workspace, keep pass-1 rules
            if (ws / "work" / "rules").is_dir():
                prev_rules = self.root / f"prev-{ws.name}"
                shutil.rmtree(prev_rules, ignore_errors=True)
                shutil.copytree(ws / "work" / "rules", prev_rules)
            shutil.rmtree(ws, ignore_errors=True)
        (ws / "scenes" / name).mkdir(parents=True)
        (ws / "scenes" / name / "Label_Index.json").symlink_to(Path(index_path).resolve())
        (ws / "scenes" / name / "data").symlink_to(Path(data_dir).resolve())
        (ws / "shared").symlink_to(self.shared)
        for fname in ("FIELDS.md", "logkit.py", "check.py", "hunt.py"):
            shutil.copy(WS_ASSETS / fname, ws / fname)
        (ws / "answers").mkdir()
        (ws / "work").mkdir()
        if draft:
            text = json.dumps(draft, ensure_ascii=False, indent=1)
            (ws / "draft.json").write_text(text, encoding="utf-8")
            # the reviewer edits a copy of the draft, so an interrupted pass never loses it
            (ws / "answers" / f"{name}.json").write_text(text, encoding="utf-8")
            if prev_rules:
                shutil.copytree(prev_rules, ws / "work" / "prev_rules")
        agent_dir = ws / ".agent"
        agent_dir.mkdir()
        entry = {"id": self.model, "name": self.model, "reasoning": self.thinking != "off",
                 "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                 "contextWindow": 200000, "maxTokens": 16000}
        doc = {"providers": {PROVIDER_ID: {
            "name": "Contest Gateway", "baseUrl": self.base_url,
            "apiKey": "$OPENAI_API_KEY", "api": "openai-completions", "models": [entry]}}}
        (agent_dir / "models.json").write_text(json.dumps(doc), encoding="utf-8")
        return ws, agent_dir

    def _render_task(self, name, minutes, money, template="TASK.md"):
        pin, pout = price_for(self.model)
        rich = money >= 0.5
        facts = {
            "SCENE": name,
            "MINUTES": f"{minutes:.0f}",
            "CAP": f"{money:.2f}",
            "MODEL": self.model,
            "PRICE_IN": f"{pin:g}",
            "PRICE_OUT": f"{pout:g}",
            "NSCENES": str(self.n_scenes),
            "LIMIT": f"{self.limit_yuan:g}",
            "EXTRA": ("预算充裕：不要急着收手，交出第一版答案后继续用规则挖漏掉的步骤和记录"
                      if rich else "预算偏紧：锁定攻击链并写清答案后就结束，不要无意义地反复查"),
        }
        text = (WS_ASSETS / template).read_text(encoding="utf-8")
        for key, value in facts.items():
            text = text.replace("{" + key + "}", str(value))
        return text

    def _consume(self, stream, scene_cost):
        pin_price, pout_price = price_for(self.model)
        for raw in iter(stream.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue
            if ev.get("type") != "message_end":
                continue
            msg = ev.get("message") or {}
            if msg.get("role") != "assistant":
                continue
            u = msg.get("usage") or ev.get("usage") or {}
            cache = int(u.get("cacheRead") or 0)
            tin = int(u.get("input") or 0) + cache + int(u.get("cacheWrite") or 0)
            tout = int(u.get("output") or 0)
            # cache hits are billed at CACHE_PRICE_RATIO x the input price (DeepSeek-style ~0.1)
            c = ((tin - cache) * pin_price + cache * pin_price * CACHE_RATIO
                 + tout * pout_price) / 1_000_000.0
            with self._lock:
                self.tokens_in += tin
                self.tokens_cache += cache
                self.tokens_out += tout
                self.messages += 1
                self.cost += c
                scene_cost[0] += c
                scene_cost[1] += 1
                scene_cost[2] += tin
                scene_cost[3] += cache

    def run_scene(self, name, index_path, data_dir, draft=None, money=0.0, minutes=0.0):
        scene_cost = [0.0, 0, 0, 0]   # yuan, messages, input tokens, cache-hit tokens
        if money <= 0.005 or minutes < 1.0:
            print(f"[agent] {name}: skipped (money={money:.3f} minutes={minutes:.1f})", file=sys.stderr)
            with self._lock:
                self.pending -= 1
            self.results[name] = {"stopped": "skipped"}
            return None
        ws, agent_dir = self._workspace(name, index_path, data_dir, draft)
        (ws / "TASK.md").write_text(self._render_task(name, minutes, money), encoding="utf-8")
        if draft:
            (ws / "PASS2.md").write_text(self._render_task(name, minutes, money, "PASS2.md"),
                                         encoding="utf-8")
        env = dict(os.environ)
        env.pop("ANSWER_PATH", None)
        env.pop("DATA_PATH", None)
        env["PI_CODING_AGENT_DIR"] = str(agent_dir)
        env["HOME"] = str(agent_dir)
        env["PYRAPI_WS"] = str(ws)
        env["OPENAI_API_KEY"] = self.api_key
        if draft:
            prompt = (f"请复核场景 {name} 的第一轮答案：先读 TASK.md、PASS2.md、shared/BLACKBOARD.md，再跑 "
                      f"python3 hunt.py seed {name} draft.json --name draft 看它的摘要。"
                      f"draft.json 是另一位分析员上一轮的答案（没有标准答案），answers/{name}.json 里已放好它的副本。"
                      f"你的任务是找出漏掉的攻击步骤、误报和错标的战术，独立核实后在副本基础上修改"
                      f"（每次写入都必须是完整答案，check.py 校验），最后更新 notes.md。"
                      f"本场景最多 {minutes:.0f} 分钟；全部 {self.n_scenes} 个场景共用 {self.limit_yuan:g} 元。")
        else:
            prompt = (f"请完成场景 {name}：先读 TASK.md 和 shared/BLACKBOARD.md。"
                      f"本场景最多 {minutes:.0f} 分钟（超出会被强制终止）；全部 {self.n_scenes} 个场景共用 {self.limit_yuan:g} 元。"
                      "没有任何参考答案：先跑 hunt.py novel，按倒三角锁定攻击链后立刻写第一版答案（用 check.py 校验）"
                      "并写 notes.md，再用剩余时间查漏改进；最后一次合法写入就是最终答案。")
        cmd = [self.pi_bin, "--print", "--mode", "json", "--no-session", "--approve",
               "--no-extensions", "--no-skills", "--no-prompt-templates",
               "--no-context-files", "--no-mcp",
               "--tools", "read,bash,write,grep,find,ls,edit",
               "--system-prompt", SYSTEM_PROMPT,
               "--provider", PROVIDER_ID, "--model", self.model,
               "--thinking", self.thinking, "--", prompt]
        t0 = time.time()
        scene_deadline = min(self.deadline, t0 + minutes * 60.0)
        proc = subprocess.Popen(cmd, cwd=str(ws), env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        reader = threading.Thread(target=self._consume, args=(proc.stdout, scene_cost), daemon=True)
        reader.start()
        stop = None
        answer = ws / "answers" / f"{name}.json"

        def sync():
            if self.on_answer:
                self.on_answer(name, answer)

        tick = 0
        while proc.poll() is None:
            time.sleep(1.0)
            tick += 1
            if tick % 5 == 0:
                kill_stuck_tools(proc.pid, self.tool_timeout)
                sync()
            if time.time() > scene_deadline:
                stop = "time"
            elif self.cost >= self.budget:
                stop = "total budget"
            if stop:
                _kill_group(proc)
                break
        proc.wait()
        reader.join(timeout=5)
        sync()
        notes = ""
        try:
            notes = (ws / "notes.md").read_text(encoding="utf-8")
        except Exception:
            pass
        size = 0
        try:
            doc = json.loads(answer.read_text(encoding="utf-8"))
            if isinstance(doc.get("physical_id_set"), list) and doc["physical_id_set"]:
                size = len(doc["physical_id_set"])
                with self._lock:
                    self.answers[name] = doc
        except Exception:
            pass
        self._append_blackboard(name, notes, size)
        with self._lock:
            self.pending -= 1
        info = {"seconds": round(time.time() - t0), "cost": round(scene_cost[0], 4),
                "messages": scene_cost[1], "input_tokens": scene_cost[2],
                "cache_share": round(scene_cost[3] / max(1, scene_cost[2]), 3),
                "cap_min": round(minutes, 1),
                "stopped": stop or "finished", "answer_ids": size, "notes_chars": len(notes)}
        print(f"[agent] {name} {info}", file=sys.stderr)
        self.results[name] = info
        return info

    def run(self, scenarios):
        for p in PASSES:
            if time.time() > self.deadline - 60:
                print(f"[agent] pass {p['name']}: no time left, skipped", file=sys.stderr)
                continue
            self.pass_no = p["name"]
            money, minutes = self._pass_caps(scenarios)
            if money <= 0.005 or minutes < 1.0:
                print(f"[agent] pass {p['name']}: skipped (money={money:.2f} minutes={minutes:.0f})",
                      file=sys.stderr)
                continue
            self.pending = len(scenarios)
            print(f"[agent] pass {p['name']}: {len(scenarios)} scenes, "
                  f"{money:.2f} yuan and {minutes:.1f} min each", file=sys.stderr)

            def work(item, money=money, minutes=minutes, p=p):
                name, index_path, data_dir = item
                draft = self.answers.get(name) if p["name"] > 1 else None
                try:
                    return self.run_scene(name, index_path, data_dir, draft, money, minutes)
                except Exception as exc:
                    print(f"[agent] {name} crashed: {exc}", file=sys.stderr)
                    return None

            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                list(pool.map(work, scenarios))

    def cleanup(self):
        if self.root:
            shutil.rmtree(self.root, ignore_errors=True)
