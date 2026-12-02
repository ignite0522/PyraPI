"""参赛智能体入口：读取盲测索引和日志，写出固定结构的 predict.json。

分析由两套可选后端驱动，规则引擎始终是确定性的执行器与安全阀：
- Pi 后端（默认）：每个场景给 Pi 一个工作区（digest/GUIDE/FIELDS/LAYOUT +
  data/ 只读 + ./apply 执行工具 + ./show 原文核对），Pi 自主读日志、写规则、
  反复用 apply 检查命中结果并修订；场景级并行控制总时长。
- 直接 API 后端（回退）：模型读样本写规则，规则引擎自检质量分并迭代。
任何后端失败/超时/超预算都回退到纯规则结果。
"""

from __future__ import annotations

import gc
import json
import os
import re
import shutil
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .agent import (analyze_scene, analyze_events, augment_with_llm,
                    llm_generate_rules, llm_revise_rules, llm_review_selection,
                    result_quality, is_external_ip, load_scene, cross_match)
from .llm import LLMClient
from .pi_agent import PiAgent

TACTIC_RE = re.compile(r"^TA\d{4}$")

OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
_raw_models = os.environ.get("OPENAI_MODEL", "[]").strip()
try:
    OPENAI_MODEL = json.loads(_raw_models)
except json.JSONDecodeError:
    OPENAI_MODEL = _raw_models
if not isinstance(OPENAI_MODEL, list):
    OPENAI_MODEL = [OPENAI_MODEL] if OPENAI_MODEL else []

ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()

EMPTY_PREDICTION = {"ta_physical_ids": {}, "physical_id_set": []}


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def validate_prediction(prediction: dict[str, Any]) -> None:
    if set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")
    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")
    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values or any(not isinstance(value, str) or not value for value in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(value, str) or not value for value in physical_ids):
        raise ValueError("physical_id_set 必须只包含非空字符串")


def _discover_scenarios(data_root: Path) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def _write_prediction(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def _should_switch(builtin_n: int, builtin_top: float, fused: dict, fused_top: float) -> bool:
    f = len(fused.get("physical_id_set") or [])
    if f == 0:
        return False
    ratio = _env_float("LLM_RULE_SWITCH_RATIO", 1.5)
    weak = _env_float("LLM_RULE_WEAK_SCORE", 10.0)
    size_ok = builtin_n == 0 or 0.5 * builtin_n <= f <= 3 * builtin_n
    return size_ok and (builtin_n == 0 or builtin_top < weak or
                        (fused_top >= ratio * builtin_top and fused_top >= weak))


def _shareable_rules(rules):
    if not isinstance(rules, dict):
        return {}
    return {k: rules[k] for k in ("suspicious_image_patterns", "suspicious_cmd_patterns",
                                  "hijack_module_names", "record_patterns")
            if rules.get(k)}


def _pi_phase(scenarios, pi: PiAgent):
    results: dict[str, dict | None] = {}
    states: dict[str, dict] = {}
    if pi is None or not pi.available():
        return results
    workers = max(1, _env_int("PI_WORKERS", 6))
    model = (pi.model or "").lower()
    rounds = _env_int("PI_ROUNDS", 4 if model.startswith("glm") else 3)
    print(f"[runner] pi model={pi.model} thinking={pi.thinking} workers={workers} rounds={rounds}",
          file=sys.stderr)

    def run_scene_rounds(name, index_path, data_dir):
        state = {}
        reviewed, keep, drops = set(), set(), set()
        rules = None

        def merge(info, rules2):
            nonlocal rules
            if rules2:
                rules = rules2
            new = (set(info.get("drops") or []) | set(info.get("keep") or [])) - reviewed
            drops.update(info.get("drops") or [])
            keep.update(info.get("keep") or [])
            reviewed.update(new)
            return new

        # PyraPI round 1: broad recall
        rules, info = pi.run_scene(name, index_path, data_dir, phase="recall", state=state)
        candidates = info.get("candidates") or []
        merge(info, rules)
        print(f"[runner] pi {name} round=1 recall {info}", file=sys.stderr)
        # refine rounds
        for rnd in range(1, max(1, rounds - 1)):
            if pi.deadline is not None and time.time() > pi.deadline:
                break
            remaining = [c for c in candidates if c["id"] not in reviewed]
            if not remaining:
                break
            sel = remaining[:60]
            ctext = "\n".join(f"{c['id']} | score={c['score']} | {','.join(c['reasons'])} | {c['line']}"
                               for c in sel)
            prior = (f"已核实 {len(reviewed)} 条（drops={len(drops)} keep={len(keep)}），"
                     f"不要重复检查这些 ID。上一版规则："
                     + json.dumps(rules or {}, ensure_ascii=False))
            rules2, info = pi.run_scene(name, index_path, data_dir,
                                        candidates_text=ctext, prior_text=prior,
                                        round_no=rnd + 1, phase="refine", state=state)
            new = merge(info, rules2)
            print(f"[runner] pi {name} round={rnd + 1} refine {info}", file=sys.stderr)
            if not new:
                break
        # precision round
        if rounds > 1 and (pi.deadline is None or time.time() <= pi.deadline):
            remaining = [c for c in candidates if c["id"] not in reviewed]
            ctext = "\n".join(f"{c['id']} | score={c['score']} | {','.join(c['reasons'])} | {c['line']}"
                               for c in remaining[:60])
            prior = (f"已核实 {len(reviewed)} 条（drops={len(drops)} keep={len(keep)}）。"
                     "请运行 ./apply_all 查看最终并集，逐条 ./show 核对，把误报写 drops.json。")
            rules2, info = pi.run_scene(name, index_path, data_dir,
                                        candidates_text=ctext, prior_text=prior,
                                        round_no=rounds, phase="precision", state=state)
            merge(info, rules2)
            print(f"[runner] pi {name} round={rounds} precision {info}", file=sys.stderr)
        payload = {"rules": rules, "drops": sorted(drops), "keep": sorted(keep),
                   "candidates": [c["id"] for c in candidates]}
        return payload, state

    def work1(item):
        name, index_path, data_dir = item
        try:
            payload, state = run_scene_rounds(name, index_path, data_dir)
            return name, payload, state
        except Exception:
            print(f"[runner] pi {name} failed\n{traceback.format_exc()}", file=sys.stderr)
            return name, None, {}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for name, payload, state in pool.map(work1, scenarios):
            results[name] = payload
            states[name] = state

    # rule bank: only portable patterns, never benign_noise_patterns
    bank = {n: _shareable_rules(p.get("rules")) for n, p in results.items()
            if p and p.get("rules")}
    print(f"[runner] rule bank scenes={len(bank)}", file=sys.stderr)

    # deterministic cross-scene matching
    cross = {}
    for name, index_path, data_dir in scenarios:
        if pi.deadline is not None and time.time() > pi.deadline:
            break
        try:
            events = load_scene(index_path, data_dir)
            cands = cross_match(events, bank, exclude=name, cap=_env_int("CROSS_CAP", 50))
            cross[name] = cands
            if cands:
                print(f"[runner] cross-scene {name}: {len(cands)} candidate hits", file=sys.stderr)
            del events
        except Exception:
            print(f"[runner] cross-scene match failed for {name}", file=sys.stderr)

    # cross review round (resume the same per-scene Pi session)
    def work2(item):
        name, index_path, data_dir = item
        payload = results.get(name)
        state = states.get(name)
        cands = cross.get(name) or []
        if not payload or not cands or not state:
            return name, payload
        reviewed = set(payload.get("drops") or []) | set(payload.get("keep") or [])
        fresh = [c for c in cands if c["id"] not in reviewed]
        if not fresh:
            return name, payload
        try:
            ctext = "\n".join(f"{c['id']} | score={c['score']} | {','.join(c['reasons'])} | {c['line']}"
                               for c in fresh[:60])
            prior = (f"这些是其他场景的规则在本场命中的候选（{len(fresh)} 条）。"
                     "请用 ./show 核对原文，攻击写 keep.json，正常写 drops.json；"
                     "已核实过的 ID 不要重复检查。")
            rules2, info = pi.run_scene(name, index_path, data_dir,
                                        candidates_text=ctext, prior_text=prior,
                                        round_no=rounds + 1, phase="cross", state=state)
            payload["drops"] = sorted(set(payload.get("drops") or []) | set(info.get("drops") or []))
            payload["keep"] = sorted(set(payload.get("keep") or []) | set(info.get("keep") or []))
            if rules2:
                payload["rules"] = rules2
            print(f"[runner] pi {name} cross-review {info}", file=sys.stderr)
        except Exception:
            print(f"[runner] cross-review failed for {name}\n{traceback.format_exc()}",
                  file=sys.stderr)
        return name, payload

    if bank and cross:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for name, payload in pool.map(work2, scenarios):
                results[name] = payload

    for name, state in states.items():
        for key in ("ws", "agent_dir"):
            if state.get(key):
                shutil.rmtree(state[key], ignore_errors=True)
    print(f"[runner] pi usage scenes={pi.scenes_run} prompt={pi.prompt_tokens} "
          f"completion={pi.completion_tokens} cost≈{pi.spent:.4f}元", file=sys.stderr)
    return results


def _llm_refine_scene(name, prediction, analyzer, rows, llm):
    """Fallback backend: model writes rules, engine self-scores, bounded
    revision, then a precision review of the evidence set."""
    try:
        max_rounds = max(1, _env_int("LLM_MAX_ROUNDS", 2))
        good_q = _env_float("LLM_QUALITY_GOOD", 50.0)
        ratio = _env_float("LLM_RULE_SWITCH_RATIO", 1.5)
        weak = _env_float("LLM_RULE_WEAK_SCORE", 10.0)
        b = len(prediction["physical_id_set"])
        b_top = rows[0][0] if rows else 0.0
        best = None
        best_q = -1.0
        prev_rules = prev_pred = None
        rules = None
        for rnd in range(max_rounds):
            if llm.deadline is not None and time.time() > llm.deadline:
                break
            if rnd == 0:
                rules = llm_generate_rules(analyzer, rows, llm)
            else:
                feedback = (f"上一轮质量分={best_q:.1f}（目标>={good_q:.0f}）；"
                            "结果过多就收紧可疑规则并补充正常模式，过少就放宽可疑规则。")
                rules = llm_revise_rules(analyzer, rows, llm, prev_rules, prev_pred, feedback)
            if not rules:
                break
            fused, an2, ch2, t2, rows2 = analyze_events(analyzer.events, rules)
            q = result_quality(fused, an2, rules, rows2)
            print(f"[runner] llm round {rnd + 1} ids={len(fused['physical_id_set'])} "
                  f"quality={q:.1f}", file=sys.stderr)
            if q > best_q:
                best_q = q
                best = (rules, fused, an2, ch2, t2, rows2)
            prev_rules, prev_pred = rules, fused
            if q >= good_q:
                break
            f_top_now = rows2[0][0] if rows2 else 0.0
            if b > 0 and b_top >= weak and f_top_now < ratio * b_top:
                break
        if best:
            rules, fused, an2, ch2, t2, rows2 = best
            f_top = rows2[0][0] if rows2 else 0.0
            if _should_switch(b, b_top, fused, f_top):
                prediction, analyzer, _chosen, _tainted, rows = fused, an2, ch2, t2, rows2
                print(f"[runner] llm rules applied (quality={best_q:.1f})", file=sys.stderr)
            else:
                print(f"[runner] llm rules kept-back (quality={best_q:.1f})", file=sys.stderr)
    except Exception:
        print(f"[runner] llm refinement failed for {name}; keeping rules\n"
              f"{traceback.format_exc()}", file=sys.stderr)
    try:
        review_min = _env_int("LLM_REVIEW_MIN_IDS", 40)
        before = len(prediction["physical_id_set"])
        prediction = llm_review_selection(prediction, analyzer, llm, min_ids=review_min)
        after = len(prediction["physical_id_set"])
        if after != before:
            print(f"[runner] llm review dropped {before - after} ids", file=sys.stderr)
    except Exception:
        print(f"[runner] llm review failed for {name}", file=sys.stderr)
    try:
        want_tactics = os.environ.get("LLM_TA_AUGMENT", "0") == "1"
        if not prediction["physical_id_set"] or want_tactics:
            prediction = augment_with_llm(prediction, analyzer, rows, llm)
    except Exception:
        print(f"[runner] llm augment failed for {name}", file=sys.stderr)
    return prediction, analyzer, rows


def _protected_for_drop(e) -> bool:
    if e["kind"] == "ecar" and e["etype"] in ("PROCESS/CREATE", "PROCESS/TERMINATE"):
        return True
    if e["kind"] == "ecar" and e["etype"] == "FILE/CREATE" and \
            re.search(r"\.(exe|dll|vbs|bat|cmd|ps1|js|scr|pri)$", (e.get("file") or ""), re.I):
        return True
    if e["kind"] == "ecar" and e["etype"] == "FLOW/CONNECT" and \
            is_external_ip(e.get("dst_ip")):
        return True
    if e["kind"] == "sysmon" and e.get("evid") == 7:
        return True
    return False


def _apply_drops(prediction, analyzer, drops):
    """Remove records the same Pi session verified as benign via ./show."""
    if not drops:
        return prediction
    by_id = {e["id"]: e for e in analyzer.events}
    selected = list(prediction["physical_id_set"])
    selected_set = set(selected)
    protect = {i for i in selected if i in by_id and _protected_for_drop(by_id[i])}
    clean, seen = [], set()
    for d in drops:
        if d in selected_set and d not in protect and d not in seen:
            seen.add(d)
            clean.append(d)
    cap = int(len(selected) * 0.30)
    clean = clean[:max(1, cap)] if clean else []
    if not clean:
        return prediction
    keep = [i for i in selected if i not in set(clean)]
    if len(keep) < 0.6 * len(selected):
        return prediction
    keep_set = set(keep)
    ta = {}
    for tactic, ids in (prediction.get("ta_physical_ids") or {}).items():
        values = ids if isinstance(ids, list) else [ids]
        kept = [v for v in values if v in keep_set]
        if kept:
            ta[tactic] = kept
    print(f"[runner] pi drops removed {len(clean)} verified-benign ids", file=sys.stderr)
    return {"ta_physical_ids": ta, "physical_id_set": keep}


def _conservative_cap(prediction, analyzer, rows):
    """When the agent could not produce rules, bound possible false positives:
    if the built-in set is large or spread over many hosts, keep only the
    top-scoring host's leading subtrees.  Training-scene-sized selections
    (single host, <=60) are unaffected."""
    ids = list(prediction.get("physical_id_set") or [])
    if not ids or not rows:
        return prediction
    by_id = {e["id"]: e for e in analyzer.events}
    hosts = {by_id[i]["host"].split(".")[0].lower() for i in ids if i in by_id and by_id[i].get("host")}
    if len(ids) <= 60 and len(hosts) <= 3:
        return prediction
    host = rows[0][1][0]
    keep_keys = set()
    top_score = rows[0][0]
    used = 0
    for score, key, f, members in rows:
        if key[0] != host:
            continue
        if used and score < 0.5 * top_score:
            break
        for m in members:
            keep_keys.add(m)
        used += 1
        if used >= 2:
            break
    keep = []
    for i in ids:
        e = by_id.get(i)
        if not e:
            continue
        if e.get("host") and e["host"].split(".")[0].lower() != host:
            continue
        if e.get("pid") is not None and (host, e["pid"]) in keep_keys:
            keep.append(i)
        elif e.get("etype") in ("USER_SESSION/LOGIN", "USER_SESSION/LOGOUT") or e["kind"] in ("syslog",):
            keep.append(i)
    if not keep:
        return prediction
    keep = keep[:80]
    keep_set = set(keep)
    ta = {}
    for tactic, vals in (prediction.get("ta_physical_ids") or {}).items():
        seq = vals if isinstance(vals, list) else [vals]
        kept = [v for v in seq if v in keep_set]
        if kept:
            ta[tactic] = kept
    print(f"[runner] conservative cap {len(ids)}->{len(keep)} (host={host})", file=sys.stderr)
    return {"ta_physical_ids": ta, "physical_id_set": keep}


def _baseline_phase(answer_root: Path, scenarios) -> None:
    """Write a cheap deterministic prediction for EVERY scene up front.

    This is the key robustness guarantee: the expensive Pi phase runs next and
    may be killed by the platform's hard 60-minute timeout. Because a valid
    baseline answer already exists on disk for every scene, such a timeout can
    never leave a scene at 0 — Pi only overwrites with something better.
    """
    for name, index_path, data_dir in scenarios:
        target = answer_root / name / "predict.json"
        if target.exists():
            continue
        try:
            prediction, analyzer, _c, _t, rows = analyze_scene(index_path, data_dir)
            prediction = _conservative_cap(prediction, analyzer, rows)
            validate_prediction(prediction)
            _write_prediction(target, prediction)
            print(f"[runner] baseline {name} ids={len(prediction['physical_id_set'])}",
                  file=sys.stderr)
        except Exception:
            print(f"[runner] baseline failed for {name}; writing empty\n"
                  f"{traceback.format_exc()}", file=sys.stderr)
            try:
                _write_prediction(target, dict(EMPTY_PREDICTION))
            except Exception:
                pass
        finally:
            gc.collect()


def _merge_scene(name, index_path, data_dir, payload, llm):
    """Re-analyze one scene and merge the Pi payload; returns a prediction or
    None to leave the already-written baseline untouched."""
    prediction, analyzer, _chosen, _tainted, rows = analyze_scene(index_path, data_dir)
    b = len(prediction["physical_id_set"])
    b_top = rows[0][0] if rows else 0.0
    rules = payload.get("rules") if payload else None
    drops = payload.get("drops") if payload else None
    keep = payload.get("keep") if payload else None
    if rules:
        try:
            fused, an2, ch2, t2, rows2 = analyze_events(analyzer.events, rules)
            f_top = rows2[0][0] if rows2 else 0.0
            builtin_ids = set(prediction["physical_id_set"])
            pi_ids = set(fused["physical_id_set"])
            keep_ids = set(keep or []) & {e["id"] for e in analyzer.events}
            union = builtin_ids | pi_ids | keep_ids
            cap = max(150, 4 * max(1, len(builtin_ids)))
            if len(union) > cap:
                ordered = list(builtin_ids) + [i for i in (keep_ids or []) if i not in builtin_ids]
                seen = set(ordered)
                ordered += [i for i in sorted(union) if i not in seen]
                union = set(ordered[:cap])
            if union and len(union) <= cap:
                # TA mapping stays with the built-in detector (the agent's
                # extra tactics proved unreliable); fall back to Pi only when
                # the built-in mapping is empty.
                ta = {}
                for tactic, vals in (prediction["ta_physical_ids"] or {}).items():
                    seq = [v for v in (vals if isinstance(vals, list) else [vals]) if v in union]
                    if seq:
                        ta[tactic] = seq[:3]
                if not ta:
                    for tactic, vals in (fused["ta_physical_ids"] or {}).items():
                        seq = [v for v in (vals if isinstance(vals, list) else [vals]) if v in union]
                        if seq:
                            ta[tactic] = seq[:3]
                prediction = {"ta_physical_ids": ta, "physical_id_set": sorted(union)}
                analyzer, rows = an2, rows2
                print(f"[runner] pi union applied builtin={len(builtin_ids)} "
                      f"pi={len(pi_ids)} union={len(union)}", file=sys.stderr)
            elif _should_switch(b, b_top, fused, f_top):
                prediction, analyzer, rows = fused, an2, rows2
                print(f"[runner] pi rules applied {b}->{len(fused['physical_id_set'])} "
                      f"(top {b_top:.1f}->{f_top:.1f})", file=sys.stderr)
            else:
                print(f"[runner] pi rules kept-back (top {b_top:.1f}->{f_top:.1f})",
                      file=sys.stderr)
        except Exception:
            print(f"[runner] pi rules failed for {name}; keeping baseline\n"
                  f"{traceback.format_exc()}", file=sys.stderr)
    elif llm is not None and llm.available():
        prediction, analyzer, rows = _llm_refine_scene(name, prediction, analyzer, rows, llm)
    # honor the agent's explicit keep list even when it produced no rules
    if keep:
        valid = {e["id"] for e in analyzer.events}
        extra = [k for k in keep if k in valid and k not in set(prediction["physical_id_set"])]
        if extra:
            merged_ids = prediction["physical_id_set"] + extra
            cap = max(150, 4 * max(1, b))
            prediction = {"ta_physical_ids": prediction["ta_physical_ids"],
                          "physical_id_set": sorted(set(merged_ids))[:cap] if len(merged_ids) > cap
                          else sorted(set(merged_ids))}
    if drops:
        prediction = _apply_drops(prediction, analyzer, drops)
    validate_prediction(prediction)
    return prediction


def _run_multi_scenario(
    answer_root: Path,
    scenarios: list[tuple[str, Path, Path]],
    pi: PiAgent | None = None,
    llm: LLMClient | None = None,
) -> int:
    answer_root.mkdir(parents=True, exist_ok=True)
    # 1) deterministic baseline for every scene first (timeout-safe floor)
    _baseline_phase(answer_root, scenarios)
    # 2) expensive agent phase
    try:
        pi_rules = _pi_phase(scenarios, pi) if pi is not None else {}
    except Exception:
        print(f"[runner] pi phase crashed; keeping baselines\n{traceback.format_exc()}",
              file=sys.stderr)
        pi_rules = {}
    # 3) upgrade scenes that have an agent contribution or an API fallback;
    #    never clobber an existing baseline with an empty/failed result.
    for name, index_path, data_dir in scenarios:
        payload = pi_rules.get(name)
        has_contribution = bool(payload and (payload.get("rules") or payload.get("drops")
                                             or payload.get("keep")))
        if not has_contribution and not (payload is None and llm is not None and llm.available()):
            continue  # leave the baseline as-is
        try:
            print(f"[runner] merge scenario={name}", file=sys.stderr)
            merged = _merge_scene(name, index_path, data_dir, payload, llm)
            if merged is not None:
                _write_prediction(answer_root / name / "predict.json", merged)
                print(f"[runner] scenario={name} ids={len(merged['physical_id_set'])} "
                      f"tactics={sorted(merged['ta_physical_ids'])}", file=sys.stderr)
        except Exception:
            # merge failed: keep whatever baseline is already on disk
            print(f"[runner] merge failed for {name}; keeping baseline\n"
                  f"{traceback.format_exc()}", file=sys.stderr)
        finally:
            gc.collect()
    (answer_root / "done.txt").write_text("", encoding="utf-8")
    return 0


def _mark_done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def main() -> int:
    if not ANSWER_PATH:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(ANSWER_PATH)
    if not DATA_PATH:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        _mark_done(answer_root)
        return 1
    data_root = Path(DATA_PATH)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        scenarios = _discover_scenarios(data_root)
        if not scenarios:
            print(f"[runner] 未在 DATA_PATH 下发现场景: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        print(f"[runner] data_root={data_root} scenarios={len(scenarios)}", file=sys.stderr)

        pkg_root = Path(__file__).resolve().parent.parent
        guides = {
            "guide": pkg_root / "submission_agent/guides/RULE_WRITING_GUIDE.md",
            "fields": pkg_root / "submission_agent/guides/FIELDS.md",
        }
        pi = None
        llm = None
        if os.environ.get("USE_PI", "1") != "0" and OPENAI_BASE_URL \
                and OPENAI_API_KEY and OPENAI_MODEL:
            pi = PiAgent(
                OPENAI_BASE_URL, OPENAI_API_KEY, OPENAI_MODEL,
                budget_yuan=_env_float("LLM_BUDGET_YUAN", 2.6),
                scene_timeout=_env_float("PI_SCENE_TIMEOUT", 420.0),
                deadline=time.time() + _env_float("PI_DEADLINE_MIN", 46.0) * 60,
                pkg_root=pkg_root, guide_files=guides,
            )
            if not pi.available():
                print("[runner] pi unavailable; falling back to direct API",
                      file=sys.stderr)
                pi = None
        if pi is None and OPENAI_BASE_URL and OPENAI_API_KEY and OPENAI_MODEL:
            llm = LLMClient(
                OPENAI_BASE_URL, OPENAI_API_KEY, [str(m) for m in OPENAI_MODEL],
                timeout=180.0, max_calls=60,
                deadline=time.time() + 45 * 60,
                budget_yuan=_env_float("LLM_BUDGET_YUAN", 1.5),
            )
            if llm.available():
                print(f"[runner] llm model={llm.model}", file=sys.stderr)
            else:
                llm = None
        return _run_multi_scenario(answer_root, scenarios, pi, llm)
    except Exception:
        print(
            f"ANSWER_PATH={ANSWER_PATH!r}",
            f"DATA_PATH={DATA_PATH!r}",
            traceback.format_exc(),
            sep=chr(10),
            file=sys.stderr,
        )
        try:
            _mark_done(answer_root)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
