#!/usr/bin/env python3
"""Scene overview for the Pi agent: hosts, users, top processes, external peers.

Usage: overview.py
Compact (<=80 lines) so the agent gets situational awareness cheaply.
"""
import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(os.environ.get("AGENT_PKG_ROOT", Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT))
from submission_agent import agent  # noqa: E402


def main():
    index = Path(os.environ["SCENE_INDEX"])
    data = Path(os.environ["SCENE_DATA"])
    events = agent.load_scene(index, data)
    hosts = Counter()
    users = Counter()
    images = Counter()
    ext_peers = Counter()
    logins = Counter()
    tmin = tmax = None
    for e in events:
        h = (e.get("host") or "").split(".")[0]
        if h:
            hosts[h] += 1
        if e.get("user"):
            users[e["user"].split("\\")[-1]] += 1
        if e["kind"] == "ecar" and e["etype"] == "PROCESS/CREATE" and e.get("image"):
            images[e["image"]] += 1
        if e["kind"] == "ecar" and e["etype"] == "FLOW/CONNECT" and agent.is_external_ip(e.get("dst_ip")):
            ext_peers[f"{e.get('dst_ip')}:{e.get('dst_port')}"] += 1
        if e["kind"] == "ecar" and e["etype"] == "USER_SESSION/LOGIN":
            logins[f"{h}/{e.get('user')}"] += 1
        ts = e.get("ts") or 0
        if ts:
            tmin = ts if tmin is None else min(tmin, ts)
            tmax = ts if tmax is None else max(tmax, ts)
    print(f"EVENTS {len(events)} hosts={len(hosts)} time=[{tmin},{tmax}]")
    print("HOSTS:", dict(hosts.most_common(15)))
    print("USERS:", dict(users.most_common(10)))
    print("TOP_IMAGES:")
    for img, n in images.most_common(18):
        print(f"  {n:6d} {img}")
    print("EXTERNAL_PEERS:", dict(ext_peers.most_common(12)))
    print("LOGINS:", dict(logins.most_common(12)))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
