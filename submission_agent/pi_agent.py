"""Pi agent integration: let Pi (a tool-using coding agent) induce rules.

The Pi process runs in a per-scene workspace and may freely use read/grep/bash
to inspect the digest, the (small) flagged records, and narrowly grep the big
logs. The deterministic engine executes the resulting rules over the full
scene; our Python remains the executor, validator and safety valve.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import sys
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from . import agent

PROVIDER_ID = "contest"
# scene parsing is memory heavy; serialize digest building across workers
_DIGEST_LOCK = threading.Lock()

SYSTEM_PROMPT = """你是资深威胁检测工程师，正在分析一个企业多源日志场景，目标是找出多步攻击链涉及的原始日志记录，同时严格控制误报（误报会扣分）。

你的产物是一份 JSON 检测规则集 rules.json。规则会被一个确定性引擎在该场景的全部日志上执行，命中的记录就是你的答案。没有标准答案可对照，你必须自己审查命中结果来判断对错。

可用资料与工具：
- GUIDE.md：规则 schema 与编写要点；
- FIELDS.md：各类日志字段速查（grep 时看它）；
- LAYOUT.md：本场景有哪些文件、格式、行数；
- digest.txt：引擎预筛的可疑进程子树 + 正常噪声样本；
- data/：该场景全部原始日志；
- `./apply rules.json`：把规则在全量日志上执行，列出**命中的每一条记录**（带 [filepath:linenumber]），并写 result.json；
- `./show <ID>`：读某条命中记录的**原始内容**（只读这一条）；
- `./overview`：全场景概览（主机、账号、高频进程、外联对端、登录）；
- `./timeline <host>`：某主机的关键事件时间线（进程/落地/外连/登录）；
- `./pidtree <host> <pid>`：某进程的子树与文件/模块/外连。

**成本红线**：data/ 原始文件极大（几万~几十万条、几十 MB）。严禁 cat/read 整个文件，严禁无 head 的宽 grep。
- 侦查：窄 grep + head，例如 `grep -F '特征' data/<host>/ecar.json | head -20`；
- 复核：命中集很小，对命中记录用 `./show <ID>` 或 `sed -n 'N,Mp' <filepath>` 读少量行核对原文，这是允许且推荐的。

工作方法（你既是规则作者也是检查员，最多迭代 3-4 次）：
1. 先读 GUIDE.md、FIELDS.md、LAYOUT.md、digest.txt，运行 ./overview 建立全局印象；
   对可疑主机用 ./timeline / ./pidtree 追进程链与外联，必要时窄 grep 原始日志核实；
2. 写 rules.json；
3. 运行 `./apply rules.json`，逐条看命中记录：
   - 有明显正常办公/运维/补丁被误命中？→ 收紧可疑规则、补充 benign_noise_patterns；
   - 攻击关键步骤漏了？→ 放宽或补充可疑规则，并用 grep/show 找证据；
   必要时用 `./show <ID>` 核对命中记录原文；
4. 反复修正直到你亲自确认命中结果既准又全，再停止。

**候选与判定（多轮）**：工作区里的 `candidates.txt` 是宽召回候选池（含正常噪声）。
你确认是正常运维的记录 ID 写进 `drops.json`，确认是攻击证据的记录 ID 写进 `keep.json`（都是 JSON 数组）。
**已经写进这两个文件的 ID，后续不要重复检查**；后续轮次只会给你"还没看过"的候选。
如果工作区存在 `prior.txt`（第 2 轮及以后），先读它了解已核实数量与上一版规则，只处理 candidates.txt 里的新候选。
不确定的候选可以先不写，留给后续轮次或 `./show` 核对后再决定。

**收尾（必做）**：最后一次 `./apply rules.json` 之后，运行 `./apply_all rules.json` 得到"内置规则 ∪ 你的规则"的并集
（带 [builtin]/[pi] 来源标注），对并集里的每一条命中记录用 `./show <ID>` 读原文逐条核对
（不要只看摘要猜）。把确认是正常办公/运维、属于误命中的记录 ID 写入 `drops.json`（JSON 数组；没有就写 `[]`），随后再跑 `./apply_all` 确认。规则只描述"可疑/正常"的模式，rules.json 必须是合法 JSON。不要向 stdout 打印规则内容。"""

PHASE_TEXT = {
    "recall": ("【PyraPI·第1轮·宽召回】目标是尽可能多中靶：候选池很大且含正常噪声，"
               "把确认是攻击证据的写 keep.json、确认正常的写 drops.json；规则可以宽一些，"
               "优先覆盖更多攻击形态。"),
    "refine": ("【PyraPI·收敛轮】目标是收敛：只处理 candidates.txt 里尚未核实的候选，"
               "收紧规则、补充正常噪声模式，减少误报。"),
    "cross": ("【PyraPI·跨场复核】下面是其他场景的规则在本场命中的候选记录。"
              "请判断它们是否真是本场的攻击证据：攻击写 keep.json，正常写 drops.json；"
              "已核实过的 ID 不要重复检查。"),
    "precision": ("【PyraPI·精度轮】目标是精度：运行 ./apply_all 看最终并集，"
                  "对入选记录逐条 ./show 读原文核对，把误报写 drops.json；"
                  "确认攻击步骤都有证据覆盖。"),
}

TASK = ("请为当前场景编写并打磨检测规则 rules.json：先读 GUIDE.md、FIELDS.md、LAYOUT.md、candidates.txt、"
        "digest.txt，按需窄 grep data/ 核实，写出 rules.json，然后反复运行 `./apply rules.json` "
        "逐条审查命中记录（必要时 ./show <ID> 核对原文），剔除误报、补齐漏掉的攻击步骤，"
        "直到你确认结果准确完整；最后用 ./show <ID> 逐条核对命中记录，把误报 ID 写入 drops.json。")

THINKING = {
    "deepseek": "medium",
    "glm": "low",
    "hy4": "off",
}


def find_pi():
    for cand in (os.environ.get("PI_BIN"), shutil.which("pi"),
                 "/opt/pi/node_modules/.bin/pi", "/usr/local/bin/pi", "/usr/bin/pi"):
        if cand and Path(cand).exists():
            return str(cand)
    return None


def pick_model(models):
    names = [str(m).strip() for m in (models or []) if str(m).strip()]
    lowered = {m.lower(): m for m in names}
    for pref in ("glm-5.3-flash", "deepseek-v4.1-flash", "deepseek-v4-1-flash",
                 "deepseek-flash", "hy4-flash", "hy4", "glm-5.3"):
        for low, orig in lowered.items():
            if low.startswith(pref):
                return orig
    return names[0] if names else None


def thinking_for(model):
    m = (model or "").lower()
    for key, level in THINKING.items():
        if m.startswith(key):
            return level
    return "off"


class PiAgent:
    def __init__(self, base_url, api_key, models, budget_yuan=2.4,
                 scene_timeout=420.0, deadline=None, pkg_root=None,
                 guide_files=None):
        self.base_url = (base_url or "").strip()
        self.api_key = (api_key or "").strip()
        self.model = pick_model(models)
        self.thinking = thinking_for(self.model)
        self.budget_yuan = budget_yuan
        self.scene_timeout = scene_timeout
        self.deadline = deadline
        self.pi_bin = find_pi()
        self.pkg_root = str(pkg_root or Path(__file__).resolve().parent.parent)
        self.guide_files = guide_files or {}
        self.spent = 0.0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.scenes_run = 0
        self._lock = threading.Lock()

    def available(self) -> bool:
        return bool(self.pi_bin and self.base_url and self.api_key and self.model)

    def _normalized_base(self) -> str:
        url = self.base_url.rstrip("/")
        if "/v1" not in url:
            url += "/v1"
        return url

    def _models_json(self) -> str:
        model = self.model
        entry = {
            "id": model, "name": model,
            "reasoning": self.thinking not in ("off",),
            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
            "contextWindow": 200000, "maxTokens": 16000,
        }
        doc = {
            "providers": {
                PROVIDER_ID: {
                    "name": "Contest Gateway",
                    "baseUrl": self._normalized_base(),
                    "apiKey": "$OPENAI_API_KEY",
                    "api": "openai-completions",
                    "models": [entry],
                }
            }
        }
        return json.dumps(doc, ensure_ascii=False)

    def _layout(self, data_dir: Path) -> str:
        lines = ["# 本场景文件布局（grep 前先看这里）", "",
                 "路径相对 data/；ecar.json 与 zeek 的 *.json 是 JSONL；windows_event_*.xml 是 XML（一个 <Event> 一条）；"
                 "syslog.log/web_access.log 是单行文本；*.bash_history 按 #时间戳 分组。", "",
                 "| 文件 | 格式 | 行数 |", "|---|---|---|"]
        for f in sorted(data_dir.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(data_dir)
            name = f.name
            fmt = ("XML(<Event>)" if name.endswith(".xml") else
                   "JSONL" if name.endswith(".json") else
                   "bash_history" if name.endswith(".bash_history") else "text")
            try:
                n = sum(1 for _ in f.open("rb"))
            except Exception:
                n = -1
            lines.append(f"| {rel} | {fmt} | {n} |")
        return "\n".join(lines) + "\n"

    def _prepare(self, name, index_path: Path, data_dir: Path):
        ws = Path(tempfile.mkdtemp(prefix=f"pi-ws-{name}-"))
        (ws / "data").symlink_to(Path(data_dir).resolve())
        with _DIGEST_LOCK:
            events = agent.load_scene(Path(index_path), Path(data_dir))
            an = agent.Analyzer(events)
            chosen, rows = an.choose()
            digest = agent._rule_sample(an, rows, max_lines=160, max_chars=12000)
            model = (self.model or "").lower()
            try:
                visible = int(os.environ.get("CAND_LIMIT", "0"))
            except ValueError:
                visible = 0
            if visible <= 0:
                visible = 220 if model.startswith("glm") else 160
            visible = max(40, min(400, visible))
            try:
                pool_limit = int(os.environ.get("CAND_POOL_LIMIT", "600"))
            except ValueError:
                pool_limit = 600
            pool_limit = max(visible, min(2000, pool_limit))
            candidates = agent.build_candidates(events, limit=pool_limit)
            del events, an, rows
        (ws / "digest.txt").write_text(digest, encoding="utf-8")
        (ws / "candidates.txt").write_text(
            "\n".join(f"{c['id']} | score={c['score']} | {','.join(c['reasons'])} | {c['line']}"
                        for c in candidates[:visible]), encoding="utf-8")
        guide = self.guide_files.get("guide")
        (ws / "GUIDE.md").write_text(
            Path(guide).read_text(encoding="utf-8") if guide and Path(guide).exists()
            else agent.RULE_SYSTEM, encoding="utf-8")
        fields = self.guide_files.get("fields")
        if fields and Path(fields).exists():
            (ws / "FIELDS.md").write_text(Path(fields).read_text(encoding="utf-8"), encoding="utf-8")
        (ws / "LAYOUT.md").write_text(self._layout(Path(data_dir)), encoding="utf-8")
        tools_dir = Path(self.pkg_root) / "submission_agent" / "tools"
        for tool_name, script in (("apply", "apply_rules.py"), ("apply_all", "apply_all_rules.py"),
                                  ("show", "show_record.py"), ("overview", "overview.py"),
                                  ("timeline", "timeline.py"), ("pidtree", "pidtree.py")):
            wrapper = ws / tool_name
            wrapper.write_text(
                "#!/bin/sh\nexec python3 \"%s/%s\" \"$@\"\n" % (tools_dir, script),
                encoding="utf-8")
            wrapper.chmod(0o755)
        return ws

    def run_scene(self, name, index_path, data_dir, candidates_text=None, prior_text=None,
                  round_no=1, phase="recall", state=None):
        if not self.available():
            return None, {"reason": "unavailable", "cost": 0.0}
        if self.deadline is not None and time.time() > self.deadline:
            return None, {"reason": "deadline", "cost": 0.0}
        if self.spent >= self.budget_yuan:
            return None, {"reason": "budget", "cost": 0.0}
        ws = None
        t0 = time.time()
        reuse = state is not None and state.get("ws") is not None
        if reuse:
            ws = Path(state["ws"])
            agent_dir = Path(state["agent_dir"])
            candidates = []
        else:
            agent_dir = Path(tempfile.mkdtemp(prefix="pi-agent-"))
        try:
            (agent_dir / "models.json").write_text(self._models_json(), encoding="utf-8")
            if not reuse:
                ws, candidates = self._prepare(name, Path(index_path), Path(data_dir))
            if prior_text:
                (ws / "prior.txt").write_text(prior_text, encoding="utf-8")
            if candidates_text is not None:
                (ws / "candidates.txt").write_text(candidates_text, encoding="utf-8")
            env = dict(os.environ)
            # never leak the answer/data mount into the agent's environment:
            # the platform treats ANSWER_PATH/done.txt as completion signals,
            # and DATA_PATH is read-only for us.
            env.pop("ANSWER_PATH", None)
            env.pop("DATA_PATH", None)
            env["PI_CODING_AGENT_DIR"] = str(agent_dir)
            env["SCENE_INDEX"] = str(Path(index_path).resolve())
            env["SCENE_DATA"] = str(Path(data_dir).resolve())
            env["AGENT_PKG_ROOT"] = str(self.pkg_root)
            env["HOME"] = str(agent_dir)
            env.setdefault("OPENAI_API_KEY", self.api_key)
            sid = re.sub(r"[^A-Za-z0-9_.-]", "-", name)[:40] or "scene"
            cmd = [self.pi_bin, "--print", "--mode", "json", "--session-id", sid, "--approve",
                   "--no-extensions", "--no-skills", "--no-prompt-templates",
                   "--no-context-files", "--no-mcp",
                   "--tools", "read,bash,write,grep,find,ls,edit",
                   "--system-prompt", SYSTEM_PROMPT,
                   "--provider", PROVIDER_ID, "--model", self.model,
                   "--thinking", self.thinking, "--",
                   PHASE_TEXT.get(phase, "") + "\n" + TASK]
            timed_out = False
            proc = subprocess.Popen(cmd, cwd=str(ws), env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    start_new_session=True)
            try:
                out_bytes, err_bytes = proc.communicate(timeout=self.scene_timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                out_bytes, err_bytes = proc.communicate()
            # parse usage
            pin = pout = 0
            tool_calls = {}
            for line in (out_bytes or b"").decode("utf-8", "replace").splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                u = ev.get("usage")
                if isinstance(u, dict):
                    pin = max(pin, int(u.get("input") or 0))
                    pout = max(pout, int(u.get("output") or 0))
                blob = json.dumps(ev, ensure_ascii=False)
                for tn in ("apply", "show", "grep", "bash", "read", "write", "edit", "ls", "find"):
                    if '"%s"' % tn in blob or '"name":"%s"' % tn in blob:
                        tool_calls[tn] = tool_calls.get(tn, 0) + 1
                        break
            from .llm import price_for
            pin_price, pout_price = price_for(self.model)
            if reuse and state is not None:
                base_in = int(state.get("last_in") or 0)
                base_out = int(state.get("last_out") or 0)
            else:
                base_in = base_out = 0
            d_in = (pin - base_in) if pin >= base_in else pin
            d_out = (pout - base_out) if pout >= base_out else pout
            d_in = max(0, d_in)
            d_out = max(0, d_out)
            cost = (d_in * pin_price + d_out * pout_price) / 1_000_000.0
            with self._lock:
                self.spent += cost
                self.prompt_tokens += d_in
                self.completion_tokens += d_out
                if not reuse:
                    self.scenes_run += 1
            if state is not None:
                state["last_in"] = pin
                state["last_out"] = pout
                state["ws"] = str(ws)
                state["agent_dir"] = str(agent_dir)
            keep = []
            keep_path = ws / "keep.json"
            if keep_path.exists():
                try:
                    value = json.loads(keep_path.read_text(encoding="utf-8"))
                    if isinstance(value, list):
                        keep = [x for x in value if isinstance(x, str)]
                except Exception:
                    keep = []
            drops = []
            drops_path = ws / "drops.json"
            if drops_path.exists():
                try:
                    value = json.loads(drops_path.read_text(encoding="utf-8"))
                    if isinstance(value, list):
                        drops = [x for x in value if isinstance(x, str)]
                except Exception:
                    drops = []
            rules_path = ws / "rules.json"
            rules = None
            if rules_path.exists():
                try:
                    value = json.loads(rules_path.read_text(encoding="utf-8"))
                    if isinstance(value, dict):
                        rules = value
                except Exception:
                    rules = None
            reason = "ok" if rules else "no_rules"
            if timed_out:
                reason = "timeout_with_rules" if rules else "timeout"
            err_tail = (err_bytes or b"")[-1500:].decode("utf-8", "replace")
            if not rules:
                print(f"[pi_agent] no rules for {name}: rc={proc.returncode} stderr={err_tail}",
                      file=sys.stderr)
            return rules, {"reason": reason, "cost": cost, "drops": drops, "keep": keep,
                           "candidates": candidates, "ws": str(ws), "agent_dir": str(agent_dir), "stderr": err_tail,
                           "seconds": time.time() - t0,
                           "prompt_tokens": pin, "completion_tokens": pout,
                           "tool_calls": tool_calls, "rc": proc.returncode,
                           "timed_out": timed_out}
        finally:
            if state is None:
                if ws is not None:
                    shutil.rmtree(ws, ignore_errors=True)
                shutil.rmtree(agent_dir, ignore_errors=True)
