#!/usr/bin/env python3
"""Process tree for one host/pid.

Usage: pidtree.py <host> <pid>
Prints the subtree (image/cmd/user/time) plus its file drops, module loads and
network connections (capped), so the agent can judge the chain cheaply.
"""
import os
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(os.environ.get("AGENT_PKG_ROOT", Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT))
from submission_agent import agent  # noqa: E402


def main():
    if len(sys.argv) < 3:
        print("usage: pidtree.py <host> <pid>")
        return 2
    host = sys.argv[1].split(".")[0].lower()
    try:
        pid = int(sys.argv[2])
    except ValueError:
        print("pid must be an integer")
        return 2
    index = Path(os.environ["SCENE_INDEX"])
    data = Path(os.environ["SCENE_DATA"])
    events = agent.load_scene(index, data)
    nodes = {}
    children = defaultdict(list)
    for e in events:
        if e["kind"] != "ecar" or e["etype"] != "PROCESS/CREATE":
            continue
        h = (e.get("host") or "").split(".")[0].lower()
        if h != host or e.get("pid") is None:
            continue
        nodes[e["pid"]] = e
        if e.get("ppid") is not None:
            children[e["ppid"]].append(e["pid"])
    if pid not in nodes:
        print(f"pid {pid} not found on {host}; try overview.py / timeline.py {host}")
        return 1
    by_pid = defaultdict(list)
    for e in events:
        if e.get("pid") is None:
            continue
        h = (e.get("host") or "").split(".")[0].lower()
        if h == host:
            by_pid[e["pid"]].append(e)

    def walk(p, depth=0):
        n = nodes.get(p)
        if not n:
            return
        print(f"{'  ' * depth}pid={p} ppid={n.get('ppid')} user={n.get('user')} "
              f"img={n.get('image')} cmd={(n.get('cmd') or '')[:120]}")
        shown = 0
        for e in sorted(by_pid.get(p, []), key=lambda x: x.get("ts") or 0):
            et = e.get("etype", "")
            if et.startswith("FILE/") or et == "MODULE/LOAD":
                if shown < 8:
                    print(f"{'  ' * (depth + 1)}{et} {e.get('file')}")
                    shown += 1
            elif et == "FLOW/CONNECT" and agent.is_external_ip(e.get("dst_ip")):
                if shown < 8:
                    print(f"{'  ' * (depth + 1)}CONN {e.get('src_ip')}->{e.get('dst_ip')}:{e.get('dst_port')}")
                    shown += 1
        for c in children.get(p, []):
            walk(c, depth + 1)

    walk(pid)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
