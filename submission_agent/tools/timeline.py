#!/usr/bin/env python3
"""Chronological key-event timeline for one host.

Usage: timeline.py <host>  (host may be short name, e.g. WS-01)
Prints process creates, script/file drops, external connections and logons,
capped so it stays cheap for the agent.
"""
import os
import re
import sys
from pathlib import Path

ROOT = Path(os.environ.get("AGENT_PKG_ROOT", Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT))
from submission_agent import agent  # noqa: E402


def main():
    if len(sys.argv) < 2:
        print("usage: timeline.py <host>")
        return 2
    host = sys.argv[1].split(".")[0].lower()
    index = Path(os.environ["SCENE_INDEX"])
    data = Path(os.environ["SCENE_DATA"])
    events = agent.load_scene(index, data)
    rows = []
    for e in events:
        h = (e.get("host") or "").split(".")[0].lower()
        if h != host:
            continue
        ts = e.get("ts") or 0
        k = e["kind"]
        et = e.get("etype", "")
        if k == "ecar" and et == "PROCESS/CREATE":
            rows.append((ts, f"PROC  pid={e.get('pid')} ppid={e.get('ppid')} user={e.get('user')} "
                             f"img={e.get('image')} cmd={(e.get('cmd') or '')[:120]}"))
        elif k == "ecar" and et == "FILE/CREATE" and re.search(r"\.(exe|dll|vbs|bat|cmd|ps1|js|scr|pri)$", e.get("file") or "", re.I):
            rows.append((ts, f"DROP  pid={e.get('pid')} file={e.get('file')}"))
        elif k == "ecar" and et == "MODULE/LOAD":
            rows.append((ts, f"MOD   pid={e.get('pid')} img={e.get('image')} file={e.get('file')}"))
        elif k == "ecar" and et == "FLOW/CONNECT" and agent.is_external_ip(e.get("dst_ip")):
            rows.append((ts, f"CONN  pid={e.get('pid')} {e.get('src_ip')}->{e.get('dst_ip')}:{e.get('dst_port')}"))
        elif k == "ecar" and et.startswith("USER_SESSION/"):
            rows.append((ts, f"SESSION {et} user={e.get('user')}"))
        elif k == "sysmon" and e.get("evid") in (1, 7, 11):
            rows.append((ts, f"SYSMON{e.get('evid')} pid={e.get('pid')} img={(e.get('image') or '')[-70:]} "
                             f"cmd={(e.get('cmd') or '')[:80]} file={(e.get('file') or '')[-70:]}"))
        elif k == "security" and e.get("evid") in (4624, 4688, 4689):
            rows.append((ts, f"SEC{e.get('evid')} user={e.get('user')} img={(e.get('image') or '')[-60:]} "
                             f"cmd={(e.get('cmd') or '')[:80]}"))
        elif k == "syslog":
            rows.append((ts, f"SYSLOG {str(e.get('msg'))[:120]}"))
    rows.sort(key=lambda x: x[0])
    print(f"TIMELINE host={host} events={len(rows)} (showing up to 160)")
    for ts, line in rows[:160]:
        print(f"{ts:.0f} {line}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
