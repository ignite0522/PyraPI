#!/usr/bin/env python3
"""Pi's inspection tool: run a rules.json over ALL scene logs and show the
concrete records it flags, so Pi can judge correctness itself.

Usage: apply_rules.py <rules.json>
No scoring, no ground truth. Prints the flagged records (ID + readable
content) grouped by host/process, plus counts, and writes result.json.
The agent reads this to decide which flags are false positives (normal
ops) or what attack steps are missing, then revises the rules.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(os.environ.get("AGENT_PKG_ROOT", Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT))
from submission_agent import agent  # noqa: E402


def readable(e):
    k = e["kind"]
    base = f"{e['id']} | {e.get('host','').split('.')[0]} |"
    if k == "ecar":
        parts = [e["etype"]]
        for key in ("user", "pid", "ppid"):
            if e.get(key) not in (None, ""):
                parts.append(f"{key}={e[key]}")
        for key in ("image", "parent", "cmd", "file"):
            if e.get(key):
                parts.append(f"{key}={e[key][:160]}")
        if e.get("dst_ip"):
            parts.append(f"dst={e['dst_ip']}:{e.get('dst_port')}")
        return base + " " + " ".join(parts)
    if k == "sysmon":
        return base + f" sysmon{e.get('evid')} img={(e.get('image') or '')[:120]} cmd={(e.get('cmd') or '')[:120]} file={(e.get('file') or '')[:120]} dst={e.get('dst_ip')}"
    if k == "security":
        return base + f" security{e.get('evid')} user={e.get('user')} img={(e.get('image') or '')[:120]} cmd={(e.get('cmd') or '')[:120]}"
    if k == "syslog":
        return base + f" syslog {str(e.get('msg'))[:200]}"
    if k == "zeek":
        j = e.get("j") or {}
        return base + f" zeek {j.get('id.orig_h')}->{j.get('id.resp_h')}:{j.get('id.resp_p')} subj={str(j.get('certificate.subject'))[:60]}"
    return base + f" {k} {str(e.get('cmd'))[:120]}"


def main():
    if len(sys.argv) < 2:
        print("usage: apply_rules.py <rules.json>")
        return 2
    try:
        rules = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"RULES_JSON_ERROR: {exc}  (fix rules.json so it is valid JSON)")
        return 1
    index = Path(os.environ["SCENE_INDEX"])
    data = Path(os.environ["SCENE_DATA"])
    events = agent.load_scene(index, data)
    try:
        pred, an, chosen, tainted, rows = agent.analyze_events(events, rules)
    except Exception as exc:
        print(f"RULE_APPLY_ERROR: {exc}")
        return 1
    by_id = {e["id"]: e for e in events}
    index = json.loads(index.read_text(encoding="utf-8"))
    ids = pred["physical_id_set"]
    # group by (host, root process) for readability
    from collections import Counter, defaultdict
    hosts = Counter(by_id[i]["host"].split(".")[0] for i in ids if by_id.get(i) and by_id[i].get("host"))
    kinds = Counter((by_id[i]["kind"], by_id[i].get("etype")) for i in ids if by_id.get(i))
    print(f"FLAGGED {len(ids)} records across hosts {dict(hosts)}")
    print(f"record types: {dict(kinds.most_common(12))}")
    print(f"tactics mapped: {pred['ta_physical_ids']}")
    print("--- flagged records (inspect for false positives / missing steps) ---")
    print("（需要核对原文时运行：./show <ID>，只会读取该条记录，安全）")
    shown = 0
    for i in ids:
        e = by_id.get(i)
        if not e:
            continue
        ent = index.get(i) or {}
        loc = f"{ent.get('filepath','?')}:{ent.get('linenumber','?')}"
        print(f"{readable(e)}  [{loc}]")
        shown += 1
        if shown >= 120:
            print(f"... ({len(ids) - shown} more omitted)")
            break
    out = {"physical_id_set": ids, "ta_physical_ids": pred["ta_physical_ids"]}
    Path("result.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("--- wrote result.json ---")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
