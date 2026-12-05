#!/usr/bin/env python3
"""Generate independent synthetic telemetry, without reading the A-board corpus.

All command lines are inert strings. This program only writes logs and labels.
The private recipe/manifest directory must never be mounted into an Agent.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from generate_synthetic import (Environment, Renderer, ROLES, check_recipe,
                                digest, dump, load_recipes, make_blind, stamp)


class NativeEnvironment(Environment):
    """A fresh organization and observation policy, with no training-file input."""

    def __init__(self, number, seed):
        # Environment needs only host_ips and a minimum to establish names.
        # No BaseScene is constructed and no train directory is consulted.
        super().__init__(number, seed, SimpleNamespace(host_ips={}, minimum=0))
        self.v2 = True
        rng = random.Random(f"{seed}/{number}/observation-policy")
        self.start = (datetime(2026, 1, 1, tzinfo=timezone.utc)
                      + timedelta(days=(number - 1) * 21 + rng.randrange(0, 7))).timestamp()
        self.window_seconds = 14 * 86400
        self.reserved_pids = defaultdict(set)
        self.clock_offsets = {key: 0.0 for key in ("ecar", "sysmon", "security", "zeek", "syslog", "web", "bash")}
        # Clock errors are collector-wide and affect normal and attack equally.
        if number in (4, 6, 9, 10, 12):
            self.clock_offsets.update(zeek=rng.choice([-17.25, 9.5, 23.125]),
                                      security=rng.choice([-.36, .52, 2.375]))
        self.omit_security_commandline = number in (3, 7, 10, 12)
        self.reverse_xml_fields = number >= 9
        self.json_separators = (", ", ": ") if number >= 9 else (",", ":")

    def spec(self, value):
        result = super().spec(value)
        if isinstance(result, dict) and result.get("host") in self.names:
            name = self.names[result["host"]]
            def local(item):
                if isinstance(item, dict):
                    return {key: (digest(f"{self.salt}/content/{val}") if key == "sha256" and isinstance(val, str) else local(val)) for key, val in item.items()}
                if isinstance(item, list):
                    return [local(val) for val in item]
                if isinstance(item, str):
                    return item.replace("@HOST_NAME@", name).replace("@HOST_FQDN@", name + "." + self.domain)
                return item
            result = local(result)
        return result

    def policy(self):
        return {
            "clock_offsets_seconds": self.clock_offsets,
            "omit_security_4688_commandline": self.omit_security_commandline,
            "xml_data_order": "reverse" if self.reverse_xml_fields else "forward",
            "json_spacing": "spaced" if self.json_separators[0] == ", " else "compact",
            "xml_fractional_seconds": 7,
            "scope": "Applied identically to background, normal controls, and attacks",
        }


def build_scene(root, name, number, seed, recipe, background_records=200000):
    from synthetic_background import build_background

    check_recipe(recipe)
    env = NativeEnvironment(number, seed)
    specs = env.spec(recipe["events"])
    env.context_users = {"windows": [], "linux": []}
    for event in specs:
        platform = "linux" if event["host"] in {"linux", "db"} else "windows"
        if event.get("user") and event["user"].upper() not in {"SYSTEM", "NT AUTHORITY\\SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"} and event["user"] not in env.context_users[platform]:
            env.context_users[platform].append(event["user"])
        for key in ("pid", "ppid", "target_pid"):
            if isinstance(event.get(key), int):
                env.reserved_pids[event["host"]].add(event[key])
    grouped, background = build_background(env, number, seed, background_records, Renderer)
    grouped = {fp: [(ts, raw, None) for ts, raw in rows] for fp, rows in grouped.items()}
    renderer = Renderer(env, specs)
    audit_events = []
    for ordinal, event in enumerate(specs):
        audit_events.append({"spec": event, "physical_ids": []})
        for fp, ts, raw in renderer.render(event):
            grouped.setdefault(fp, []).append((ts, raw, ordinal))
    scene = Path(root) / "scenes" / name
    scene.mkdir(parents=True, exist_ok=False)
    index, positives, tactics = {}, [], defaultdict(list)
    steps = {key: [] for key in recipe["steps"]}
    counts = {}
    for fp, rows in sorted(grouped.items()):
        rows.sort(key=lambda item: item[0])
        destination = scene / fp
        destination.parent.mkdir(parents=True, exist_ok=True)
        xml = destination.suffix == ".xml"
        # Actual channel sequence numbers are monotonic within each export.
        sequence_start = int(digest(env.salt + fp)[:6], 16)
        with destination.open("w", encoding="utf-8", newline="\n") as handle:
            if xml:
                handle.write('<?xml version="1.0" encoding="utf-8"?>\n<Events>\n')
            for number_in_file, (_ts, raw, event_number) in enumerate(rows, 1):
                if xml:
                    raw = re.sub(r'<EventRecordID>\d+</EventRecordID>',
                                 f'<EventRecordID>{sequence_start + number_in_file}</EventRecordID>', raw)
                handle.write(raw + "\n")
                rid = "pr-" + digest(f"{env.salt}/{fp}/{number_in_file}")[:24]
                if rid in index:
                    raise ValueError("Physical record ID collision")
                index[rid] = {"filepath": fp, "linenumber": number_in_file}
                if event_number is not None:
                    audit = audit_events[event_number]
                    audit["physical_ids"].append(rid)
                    event = audit["spec"]
                    if event.get("step"):
                        positives.append(rid)
                        steps[event["step"]].append(rid)
                        for tactic in event["ta"]:
                            tactics[tactic].append(rid)
            if xml:
                handle.write("</Events>\n")
        counts[fp] = len(rows)
    dump(scene / "Label_Index.json", index)
    dump(scene / "Label.json", {"ta_physical_ids": dict(sorted(tactics.items())),
                               "physical_id_set": positives, "storyline_attack_steps": steps})
    make_blind(scene, Path(root) / "blind" / name)
    background.update(source_kind="independent_synthetic", reused_a_records=0,
                      recipe_time_scale=1, source_scene=None)
    metadata = {
        "scene": name, "key": recipe["key"], "title": recipe["title"],
        "focus": recipe["focus"], "steps": recipe["steps"], "notes": recipe.get("notes", []),
        "environment": {"domain": env.domain, "hosts": env.names, "ips": env.ips,
                        "start_utc": stamp(env.start), "window_seconds": env.window_seconds,
                        "telemetry_policy": env.policy()},
        "background": background, "events": audit_events,
    }
    dump(Path(root) / "metadata" / f"{name}.json", metadata)
    return {
        "scene": name, "train_scene": f"A{number + 3}", "key": recipe["key"], "title": recipe["title"],
        "records": len(index), "attack_records": len(positives), "steps": len(steps),
        "tactics": sorted(tactics), "injected_normal_records": sum(len(item["physical_ids"])
        for item in audit_events if not item["spec"].get("step")),
        "files": len(counts), "source_counts": counts, "background": background,
    }


def readme(manifest):
    rows = manifest["scenes"]
    lines = [
        "# PyraPI 独立合成回归集 v2", "",
        f"{len(rows)} 场景，{sum(row['records'] for row in rows):,} 条记录；种子 {manifest['seed']}。",
        "所有日志为离线遥测模拟，不执行命令，不复用 A 榜日志正文，不代表真实 B 榜分布。", "",
        "## 数据入口", "",
        "`scenes/` 保存官方格式 data、Label_Index.json、Label.json。`blind/` 只含 data 和索引，给 Agent 只读挂载。",
        "`metadata/`、manifest、质量报告和此说明只供离线审计，不得挂给 Agent。",
        "scenes 与 blind 优先使用硬链接，修改时应重新生成到新目录。", "",
        "| 场景 | train目录 | 机制与观测挑战 | 记录数 | 攻击证据 | 步骤 |",
        "|---|---|---|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(f"| {row['scene']} | {row['train_scene']} | {row['title']} | {row['records']:,} | {row['attack_records']} | {row['steps']} |")
    lines += [
        "", "## 设计与标签", "",
        "背景从多日正常业务活动的会话、进程、文件和网络关系生成，约20万条/场，保留完整活动链，不截断单条凑数。每场都有七类日志。",
        "攻击与正常使用同一个渲染器、同一主机采集策略、同一字段精度。正常对照包含新文件、隐藏暂存、外部下载上传与完整执行链；攻击包含跨日重复、既有工具/账号和内网滥用。",
        "TA证据只来自直接支持该战术的事件；登录不会自动当成初始访问。物理集合覆盖配方明确编写的恶意活动，步骤集合的并集与物理集合相同。日志记录不含step/ta/reason等私有标签字段。",
        "部分场景缺失Security命令行、存在采集源时间偏移；TLS1.3未解密连接不会杜撰HTTP正文或证书可见性。具体采集条件只在私有metadata说明。", "",
        "## 冻结评估", "",
        "S01–S08（A4–A11）供开发，S09–S12（A12–A15）供冻结后评估。两组使用不同业务模板组、组织/账号、日期与序列化配置，不共享A背景或同一日志记录。",
        "两组仍共享日志schema和基础渲染代码，不能称为真实独立采集或B分布的无偏估计；留出配方作者也看过当前Agent，存在设计者偏差。",
        "只向Agent提供blind，固定Agent版本/模型/预算，分别汇报攻击场景均分、最低分、TA/ID/步骤得分、纯正常场误报。不要把纯正常满分混入后夸大能力。",
        "修复通用问题后再看留出分；不能根据留出答案反复修到满分并继续称其为盲测。高分只能说明通过这些已知压力条件，不能承诺B榜成绩。", "",
        "## 重现与验收", "",
        "在PyraPI根目录：", "",
        "```powershell",
        f"python scripts/generate_synthetic_v2.py --output-root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild --seed {manifest['seed']}",
        "python scripts/validate_synthetic.py --root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild --scorer E:/Work/datacon/APT_AGENT/参赛者初始Docker/scoring/score_predictions_v2.py --output E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild/validation.json",
        "python scripts/audit_synthetic_quality.py --root E:/Work/datacon/APT_AGENT/synthetic_train_v2_rebuild",
        "```", "",
        "输出目录必须不存在。quality_audit.json检查覆盖、来源、对照与格式捷径；validation.json检查全部物理位置/标签/跨源身份及评分器投影。两者均不是Agent实测成绩。", "",
    ]
    return "\n".join(lines)


def generate(output_root, seed=20261206, background_records=200000, only=None):
    root = Path(output_root).resolve()
    if root.exists():
        raise ValueError(f"Output directory already exists: {root}")
    recipes = load_recipes()
    for recipe in recipes:
        check_recipe(recipe)
    wanted = set(only or [f"S{i:02d}" for i in range(1, len(recipes) + 1)])
    valid = {f"S{i:02d}" for i in range(1, len(recipes) + 1)}
    if not wanted <= valid:
        raise ValueError(f"Unknown scene selection: {sorted(wanted - valid)}")
    root.mkdir(parents=True, exist_ok=False)
    rows = []
    for i, recipe in enumerate(recipes, 1):
        name = f"S{i:02d}"
        if name not in wanted:
            continue
        row = build_scene(root, name, i, seed, recipe, background_records)
        rows.append(row)
        print(f"{name}: {row['records']:,} records, {row['attack_records']} attack, "
              f"{row['injected_normal_records']} normal controls", flush=True)
    manifest = {
        "schema_version": 2, "seed": seed, "generator": "PyraPI independent synthetic v2",
        "source_data_root": None, "reused_a_records": 0, "independent_real_capture": False,
        "background_policy": "Generate coherent normal activity chains without reading original A or v1 logs.",
        "scenes": rows,
        "splits": {"development": [row["scene"] for row in rows if int(row["scene"][1:]) <= 8],
                   "holdout": [row["scene"] for row in rows if int(row["scene"][1:]) > 8]},
        "limitations": ["All telemetry is authored simulation; no actual adversary execution.",
                        "Collectors and primitive renderers are shared across splits.",
                        "No knowledge of B-board ground truth; no promise of B-board score improvement.",
                        "Ground truth represents explicit authored attack intent, not an independently captured incident."],
        "file_sha256": {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in
                        ("generate_synthetic_v2.py", "generate_synthetic.py", "synthetic_background.py",
                         "synthetic_windows.json", "synthetic_linux.json")},
    }
    dump(root / "manifest.json", manifest)
    (root / "README.md").write_text(readme(manifest), encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--seed", type=int, default=20261206)
    parser.add_argument("--background-records", type=int, default=200000)
    parser.add_argument("--only", nargs="+")
    args = parser.parse_args(argv)
    if args.background_records < 100:
        parser.error("--background-records must be at least 100 (complete coverage prelude is retained)")
    generate(args.output_root, args.seed, args.background_records, args.only)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
