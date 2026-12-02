#!/usr/bin/env python3
"""Union tool: apply BOTH the built-in detector and the agent's rules, list the
union of flagged records with provenance, so the agent can review every record
(recall + precision) inside the same session.

Usage: apply_all_rules.py <rules.json>
Writes union.json and prints records tagged [builtin] / [pi] / [both].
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
    base = f"{e['id']} | {e.get('host', '').split('.')[0]} |"
    if k == "ecar":
        parts = [e["etype"]]
        if e.get("pid") is not None:
            parts.append(f"pid={e['pid']}")
        for key in ("user", "image", "cmd", "file"):
            if e.get(key):
                parts.append(f"{key}={e[key][:120]}")
        if e.get("dst_ip"):
            parts.append(f"dst={e['dst_ip']}:{e.get('dst_port')}")
        return base + " " + " ".join(parts)
    if k == "sysmon":
        return base + f" sysmon{e.get('evid')} img={(e.get('image') or '')[:100]} cmd={(e.get('cmd') or '')[:100]} file={(e.get('file') or '')[:100]}"
    if k == "security":
        return base + f" security{e.get('evid')} user={e.get('user')} img={(e.get('image') or '')[:100]}"
    if k == "syslog":
        return base + f" syslog {str(e.get('msg'))[:160]}"
    if k == "zeek":
        j = e.get("j") or {}
        return base + f" zeek {j.get('id.orig_h')}->{j.get('id.resp_h')}:{j.get('id.resp_p')}"
    return base + f" {k} {str(e.get('cmd'))[:100]}"


def main():
    if len(sys.argv) < 2:
        print("usage: apply_all_rules.py <rules.json>")
        return 2
    try:
        rules = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"RULES_JSON_ERROR: {exc}")
        return 1
    index = Path(os.environ["SCENE_INDEX"])
    data = Path(os.environ["SCENE_DATA"])
    events = agent.load_scene(index, data)
    builtin, _an, _c, _t, _r = agent.analyze_events(events)
    pi_pred, _an2, _c2, _t2, _rows2 = agent.analyze_events(events, rules)
    b = set(builtin["physical_id_set"])
    p = set(pi_pred["physical_id_set"])
    keep = set()
    drops = set()
    for fname, bucket in (("keep.json", keep), ("drops.json", drops)):
        try:
            value = json.loads(Path(fname).read_text(encoding="utf-8"))
            if isinstance(value, list):
                bucket.update(x for x in value if isinstance(x, str))
        except Exception:
            pass
    union = (b | p | keep) - drops
    by_id = {e["id"]: e for e in events}
    index_doc = json.loads(index.read_text(encoding="utf-8"))
    kinds = {}
    for i in union:
        e = by_id.get(i)
        if not e:
            continue
        if i in keep and i not in b and i not in p:
            tag = "keep"
        elif i in b and i in p:
            tag = "both"
        else:
            tag = "builtin" if i in b else "pi"
        kinds[e["kind"] + "/" + e.get("etype", "")] = kinds.get(e["kind"] + "/" + e.get("etype", ""), 0) + 1
        ent = index_doc.get(i) or {}
        print(f"[{tag}] {readable(e)}  [{ent.get('filepath','?')}:{ent.get('linenumber','?')}]")
    print(f"UNION {len(union)} = builtin {len(b)} + pi {len(p)} (both {len(b & p)})")
    print(f"types: {kinds}")
    Path("union.json").write_text(json.dumps(
        {"physical_id_set": sorted(union),
         "ta_physical_ids": builtin["ta_physical_ids"],
         "pi_ta_physical_ids": pi_pred["ta_physical_ids"]},
        ensure_ascii=False, indent=2), encoding="utf-8")
    print("--- wrote union.json ---")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
