#!/usr/bin/env python3
"""Inspect missing lifecycle endpoints and cross-source successful logins.

Usage: python3 complete.py <scene> <answer.json> [--name completion]

Outputs: work/hits/<name>.jsonl and work/<name>.report.json.
Only physical_id_set supplies anchors. Candidates are diagnostics for PI to
inspect and select with its own rules, never automatic additions to an answer.
No module, file, or network activity is expanded from a matching process ID.
"""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
import json
import math
import ntpath
from pathlib import Path
import posixpath
import re
import sys

import logkit


CLOCK_SKEW = 2.0
DEFAULT_LIMIT = 200
PREVIEW_LIMIT = 12
PROCESS_EVENTS = {
    ("ecar", "PROCESS/CREATE"): "create",
    ("ecar", "PROCESS/TERMINATE"): "terminate",
    ("sysmon", "1"): "create",
    ("sysmon", "5"): "terminate",
    ("security", "4688"): "create",
    ("security", "4689"): "terminate",
}
LOGIN_TYPES = {
    "interactive": 2,
    "local": 2,
    "console": 2,
    "network": 3,
    "unlock": 7,
    "newcredentials": 9,
    "remoteinteractive": 10,
    "remote": 10,
    "cachedinteractive": 11,
}


_PRIVATE_IP = re.compile(
    r"^(?:10\.|127\.|169\.254\.|0\.|255\.|192\.168\.|"
    r"172\.(?:1[6-9]|2\d|3[01])\.|::1$|fe80|fc|fd)", re.I,
)
# A filename on this many hosts is shared infrastructure, not an attacker artifact.
CROSS_HOST_FILE_MAX_HOSTS = 5
# attacker-brought files live OUTSIDE these OS locations; a shared name whose
# selected occurrence sits in a system dir is just a normal system binary.
_SYSTEM_PATH = re.compile(
    r"(?:^|[\\/])(?:windows|winnt)[\\/]"
    r"|[\\/]program files(?: \(x86\))?[\\/]"
    r"|^/(?:usr/(?:bin|sbin|lib|lib64|libexec)|bin|sbin|lib|lib64)/",
    re.IGNORECASE,
)
CROSS_HOST_PER_REASON = 60


def _ext_addr(value):
    v = str(value or "").strip().strip("[]").casefold()
    if not v or v in ("-", "::", "0.0.0.0") or _PRIVATE_IP.match(v):
        return ""
    # keep IPv4/IPv6 literals and DNS names; drop internal-looking single labels
    if re.search(r"[a-z]", v) and "." not in v:
        return ""
    return v


def _basename(value):
    v = str(value or "").strip().strip('"').replace("\\", "/")
    name = v.split("/")[-1].casefold()
    return name if "." in name and len(name) >= 5 else ""


def _nonsystem_basename(value):
    """basename only when the full path is NOT under an OS directory."""
    raw = str(value or "").strip().strip('"')
    if not raw or _SYSTEM_PATH.search(raw) or _SYSTEM_PATH.search(raw.replace("\\", "/")):
        return ""
    return _basename(value)


def _number(value):
    try:
        return int(value, 16) if str(value).lower().startswith("0x") else int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _time(value):
    try:
        value = float(value)
        return value if math.isfinite(value) and value > 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def _host(fp, fields):
    parts = str(fp).replace("\\", "/").split("/")
    host = parts[-2] if len(parts) >= 3 else fields.get("host", "")
    return str(host).rstrip(".").casefold()


def _image(value):
    value = str(value or "").strip()
    if value.startswith("/") and not value.startswith("//"):
        return posixpath.normpath(value)
    if "\\" in value or re.match(r"^[a-zA-Z]:/", value):
        return ntpath.normcase(ntpath.normpath(value)) if ntpath.isabs(value) else ""
    if value.startswith("//"):
        return ntpath.normcase(ntpath.normpath(value))
    return ""


def _identity(value):
    value = str(value or "").strip().strip("{}").casefold()
    if value in ("", "-", "none", "null"):
        return ""
    return value if value.replace("-", "").strip("0") else ""


def _base(rid, fp, number, raw, fields):
    return {
        "id": rid, "fp": fp, "n": number, "raw": raw,
        "src": fields.get("src"), "event": str(fields.get("event", "")),
        "host": _host(fp, fields), "ts": _time(fields.get("ts")),
    }


def _process(rid, fp, number, raw, fields):
    phase = PROCESS_EVENTS.get(
        (fields.get("src"), str(fields.get("event", "")).upper())
    )
    if not phase:
        return None
    node = _base(rid, fp, number, raw, fields)
    node.update(
        kind="process", phase=phase, pid=_number(fields.get("pid")),
        image=_image(fields.get("image")),
    )
    original = fields.get("_", {})
    identity = ""
    if node["src"] == "ecar":
        identity = fields.get("object_id") or original.get("objectID")
    elif node["src"] == "sysmon":
        identity = fields.get("process_guid") or original.get("ProcessGuid")
    node["identity"] = _identity(identity)
    if not node["host"] or not node["ts"] or not node["image"]:
        return None
    return node if node["pid"] is not None and node["pid"] > 0 else None


def _principal(fields):
    original = fields.get("_", {})
    user = str(fields.get("user") or "").strip()
    domain = str(original.get("TargetDomainName") or original.get("domain") or "")
    if "\\" in user:
        domain, user = user.rsplit("\\", 1)
    elif "@" in user:
        user, domain = user.rsplit("@", 1)
    return domain.strip().casefold(), user.strip().casefold()


def _login(rid, fp, number, raw, fields):
    src, event = fields.get("src"), str(fields.get("event", "")).upper()
    if (src, event) not in (("ecar", "USER_SESSION/LOGIN"), ("security", "4624")):
        return None
    original = fields.get("_", {})
    outcome = str(fields.get("outcome") or "").strip().casefold()
    if outcome and outcome not in ("success", "successful", "succeeded", "0", "true"):
        return None
    kind = fields.get("logon_type") or original.get("logon_type")
    logon_type = _number(kind)
    if logon_type is None:
        logon_type = LOGIN_TYPES.get(re.sub(r"[\s_-]", "", str(kind).casefold()))
    if logon_type not in (2, 3, 7, 9, 10, 11):
        return None
    domain, user = _principal(fields)
    if (
        not user or user.endswith("$") or domain == "nt authority"
        or user in ("system", "local service", "network service", "anonymous logon", "root")
        or re.fullmatch(r"(?:dwm|umfd)-\d+", user)
    ):
        return None
    session = _number(fields.get("logon_id"))
    if session is None or session <= 0 or session in (0x3E4, 0x3E5, 0x3E7):
        return None
    node = _base(rid, fp, number, raw, fields)
    if not node["host"] or not node["ts"]:
        return None
    node.update(
        kind="login", domain=domain, user=user, session=session,
        logon_type=logon_type, confirmed=src == "security" or bool(outcome),
    )
    return node


def _stable_key(node):
    return node["host"], node["src"], node["identity"]


def _track_identity(states, node):
    if not node["identity"]:
        return
    key = _stable_key(node)
    state = states.setdefault(key, {
        "signature": (node["pid"], node["image"]), "invalid": False,
        "create": None, "terminate": None,
    })
    if state["signature"] != (node["pid"], node["image"]):
        state["invalid"] = True
    times = state[node["phase"]]
    if times is None:
        times = (node["ts"], node["ts"])
    else:
        times = min(times[0], node["ts"]), max(times[1], node["ts"])
    state[node["phase"]] = times
    if times[1] - times[0] > CLOCK_SKEW:
        state["invalid"] = True
    start, end = state["create"], state["terminate"]
    if start and end and end[0] < start[0]:
        state["invalid"] = True


def _edge(graph, left, right, reason):
    if left["id"] != right["id"]:
        graph[left["id"]].setdefault(right["id"], reason)
        graph[right["id"]].setdefault(left["id"], reason)


def _star(graph, nodes, reason):
    for node in nodes[1:]:
        _edge(graph, nodes[0], node, reason)


def _components(graph, ids):
    unseen = set(ids)
    for start in sorted(unseen):
        if start not in unseen:
            continue
        unseen.remove(start)
        component, queue = {start}, [start]
        while queue:
            rid = queue.pop()
            neighbors = unseen.intersection(graph[rid])
            unseen.difference_update(neighbors)
            component.update(neighbors)
            queue.extend(neighbors)
        yield component


def _process_edges(nodes, states, graph):
    groups = defaultdict(list)
    strong = defaultdict(list)
    bridges = defaultdict(lambda: defaultdict(list))
    blocked = set()
    for node in nodes:
        if node["identity"]:
            key = _stable_key(node)
            if states[key]["invalid"]:
                blocked.add(node["id"])
            else:
                strong[key].append(node)
        groups[node["host"], node["pid"], node["src"]].append(node)
        bridges[node["host"], node["pid"], node["image"], node["phase"]][node["src"]].append(node)
    for group in strong.values():
        _star(graph, group, "process_identity")

    # Use the entire PID timeline: another CREATE, even with another image,
    # starts a new interval and prevents weak linkage to an earlier instance.
    for group in groups.values():
        creates = defaultdict(list)
        for node in group:
            if node["phase"] == "create":
                creates[node["ts"]].append(node)
        starts = sorted(creates)
        intervals = defaultdict(list)
        for node in group:
            if node["phase"] == "terminate":
                slot = bisect_right(starts, node["ts"]) - 1
                if slot >= 0:
                    intervals[starts[slot]].append(node)
        for start, exits in intervals.items():
            cluster = creates[start] + exits
            if any(node["id"] in blocked for node in cluster):
                continue
            identities = {node["identity"] for node in cluster if node["identity"]}
            if len(identities) > 1 or len({node["image"] for node in cluster}) != 1:
                continue
            if max(node["ts"] for node in exits) - min(node["ts"] for node in exits) > CLOCK_SKEW:
                continue
            if identities:
                known = next(node for node in cluster if node["identity"])
                state = states[_stable_key(known)]
                if state["create"] and abs(state["create"][0] - start) > CLOCK_SKEW:
                    continue
                if state["terminate"] and any(
                    abs(state["terminate"][0] - node["ts"]) > CLOCK_SKEW for node in exits
                ):
                    continue
            _star(graph, cluster, "process_lifecycle")

    local_instances = {
        rid: instance
        for instance, component in enumerate(_components(graph, (node["id"] for node in nodes)))
        for rid in component
    }
    for sources in bridges.values():
        _unique_bridges(
            sources, graph, "process_cross_source", lambda left, right: True,
            lambda left, right: left["id"] not in blocked and right["id"] not in blocked,
        )

    # Pairwise unique bridges can still join two reused-PID lifetimes through
    # a third source. Reject that entire set of bridges, not the local evidence.
    by_id = {node["id"]: node for node in nodes}
    ambiguous = 0
    for component in _components(graph, by_id):
        source_instances = defaultdict(set)
        for rid in component:
            source_instances[by_id[rid]["src"]].add(local_instances[rid])
        if any(len(instances) > 1 for instances in source_instances.values()):
            ambiguous += 1
            for rid in component:
                for other, reason in list(graph[rid].items()):
                    if reason == "process_cross_source":
                        del graph[rid][other]
                        del graph[other][rid]
    return len({_stable_key(node) for node in nodes if node["id"] in blocked}), ambiguous


def _unique_bridges(sources, graph, reason, compatible, linkable=lambda left, right: True):
    names = sorted(sources)
    for offset, name in enumerate(names):
        left = sorted(sources[name], key=lambda node: (node["ts"], node["id"]))
        left_times = [node["ts"] for node in left]
        for other in names[offset + 1:]:
            right = sorted(sources[other], key=lambda node: (node["ts"], node["id"]))
            right_times = [node["ts"] for node in right]
            for node in left:
                start = bisect_left(right_times, node["ts"] - CLOCK_SKEW)
                end = bisect_right(right_times, node["ts"] + CLOCK_SKEW)
                matches = [item for item in right[start:end] if compatible(node, item)]
                if len(matches) != 1:
                    continue
                match = matches[0]
                start = bisect_left(left_times, match["ts"] - CLOCK_SKEW)
                end = bisect_right(left_times, match["ts"] + CLOCK_SKEW)
                reverse = [item for item in left[start:end] if compatible(item, match)]
                if len(reverse) == 1 and linkable(node, match):
                    _edge(graph, node, match, reason)


def _login_edges(nodes, graph):
    groups = defaultdict(lambda: defaultdict(list))
    for node in nodes:
        groups[node["host"], node["user"], node["session"], node["logon_type"]][node["src"]].append(node)
    for sources in groups.values():
        _unique_bridges(
            sources, graph, "login_cross_source",
            lambda left, right: (
                (left["confirmed"] or right["confirmed"])
                and (not left["domain"] or not right["domain"] or left["domain"] == right["domain"])
            ),
        )


def _cross_host_candidates(scene, index, selected, anchor_hosts, raw_selected):
    """Records on OTHER hosts that carry an artifact the attacker already brought:
    the same external C2 address / domain / cert, or the same (non-ubiquitous)
    filename. Internal lateral movement and system tools never match by design."""
    ips, names, files = set(), set(), set()
    for rid, raw in raw_selected.items():
        entry = index[rid]
        f = logkit.fields(entry["filepath"], raw)
        for key in ("dst_ip", "src_ip"):
            a = _ext_addr(f.get(key))
            if a:
                ips.add(a)
        for key in ("sni", "query", "cert_issuer", "fingerprint"):
            a = _ext_addr(f.get(key))
            if a and (key == "fingerprint" or "." in a or ":" in a):
                names.add(a)
        for key in ("file", "image"):
            b = _nonsystem_basename(f.get(key))
            if b:
                files.add(b)
    if not (ips or names or files):
        return []
    # count hosts per filename scene-wide; drop ubiquitous (shared software) names
    file_hosts = defaultdict(set)
    if files:
        for fp in logkit.files(scene):
            for rid, _n, raw in logkit.iter_records(scene, fp):
                f = logkit.fields(fp, raw)
                for key in ("file", "image"):
                    b = _nonsystem_basename(f.get(key))
                    if b in files:
                        file_hosts[b].add(_host(fp, f))
        files = {b for b in files if 2 <= len(file_hosts[b]) <= CROSS_HOST_FILE_MAX_HOSTS}
    out, counts = [], Counter()
    for fp in logkit.files(scene):
        host = _host(fp, {})
        if host in anchor_hosts:
            continue
        for rid, number, raw in logkit.iter_records(scene, fp):
            if rid in selected:
                continue
            f = logkit.fields(fp, raw)
            reason = ioc = None
            for key in ("dst_ip", "src_ip"):
                a = _ext_addr(f.get(key))
                if a in ips:
                    reason, ioc = "cross_host_c2", a; break
            if not reason:
                for key in ("sni", "query", "cert_issuer", "fingerprint"):
                    a = _ext_addr(f.get(key))
                    if a in names:
                        reason, ioc = "cross_host_infra", a; break
            if not reason and files:
                for key in ("file", "image"):
                    if _nonsystem_basename(f.get(key)) in files:
                        reason, ioc = "cross_host_file", _nonsystem_basename(f.get(key)); break
            if not reason or counts[reason] >= CROSS_HOST_PER_REASON:
                continue
            counts[reason] += 1
            out.append({
                "id": rid, "fp": fp, "n": number, "raw": raw,
                "src": f.get("src"), "event": str(f.get("event", "")),
                "host": host, "ts": _time(f.get("ts")),
                "label": "completion/" + reason, "reason": reason,
                "anchor_id": None, "via_id": None, "ioc": ioc,
            })
    return out


def collect_candidates(scene, selected_ids, max_candidates=DEFAULT_LIMIT, cross_host=False):
    """Return (bounded hunt-compatible candidates, bounded diagnostic report)."""
    if not isinstance(selected_ids, list) or any(not isinstance(rid, str) for rid in selected_ids):
        raise ValueError("physical_id_set must be a list of strings")
    if max_candidates < 1:
        raise ValueError("max_candidates must be positive")
    selected = set(selected_ids)
    index = logkit.index(scene)
    known = selected & index.keys()
    raw_selected = logkit.records_by_id(scene, sorted(known))
    process_keys, login_keys = set(), set()
    anchors = {}
    for rid, raw in raw_selected.items():
        entry = index[rid]
        fp, number = entry["filepath"], int(entry["linenumber"])
        fields = logkit.fields(fp, raw)
        node = _process(rid, fp, number, raw, fields) or _login(rid, fp, number, raw, fields)
        if node:
            anchors[rid] = node
            if node["kind"] == "process":
                process_keys.add((node["host"], node["pid"]))
            else:
                login_keys.add((node["host"], node["user"], node["session"]))
    process_hosts = {key[0] for key in process_keys}
    hosts = process_hosts | {key[0] for key in login_keys}
    nodes, states = {}, {}
    scanned = 0
    for fp in logkit.files(scene) if hosts else ():
        if _host(fp, {}) not in hosts:
            continue
        for rid, number, raw in logkit.iter_records(scene, fp):
            scanned += 1
            fields = logkit.fields(fp, raw)
            process = _process(rid, fp, number, raw, fields)
            if process and process["host"] in process_hosts:
                _track_identity(states, process)
                if (process["host"], process["pid"]) in process_keys:
                    nodes[rid] = process
            login = _login(rid, fp, number, raw, fields)
            if login and (login["host"], login["user"], login["session"]) in login_keys:
                nodes[rid] = login
    graph = defaultdict(dict)
    invalid, ambiguous = _process_edges(
        [node for node in nodes.values() if node["kind"] == "process"], states, graph,
    )
    _login_edges([node for node in nodes.values() if node["kind"] == "login"], graph)
    visited = {rid: (rid, None, None) for rid in sorted(anchors) if rid in nodes}
    queue = deque(visited)
    while queue:
        rid = queue.popleft()
        for other, reason in sorted(graph[rid].items()):
            if other not in visited:
                visited[other] = visited[rid][0], rid, reason
                queue.append(other)
    candidates = []
    for rid in visited.keys() - selected:
        node = nodes[rid]
        anchor, via, reason = visited[rid]
        candidates.append({
            **node, "label": "completion/" + reason,
            "reason": reason, "anchor_id": anchor, "via_id": via,
        })
    if cross_host:
        seen = {c["id"] for c in candidates}
        for extra in _cross_host_candidates(scene, index, selected, hosts, raw_selected):
            if extra["id"] not in seen:
                seen.add(extra["id"])
                candidates.append(extra)
    candidates.sort(key=lambda node: (node["host"], node["ts"], node["src"], node["id"]))
    total = len(candidates)
    report = {
        "scene": scene, "diagnostic_only": True,
        "selected_ids": len(selected),
        "unknown_selected_count": len(selected - known),
        "unknown_selected_ids": sorted(selected - known)[:PREVIEW_LIMIT],
        "unreadable_selected_count": len(known - raw_selected.keys()),
        "anchor_counts": dict(Counter(node["kind"] for node in anchors.values())),
        "ignored_selected_count": len(raw_selected) - len(anchors),
        "scanned_records": scanned,
        "considered_records": len(nodes),
        "invalid_identity_groups": invalid,
        "ambiguous_process_components": ambiguous,
        "candidate_total": total,
        "candidate_written": min(total, max_candidates),
        "max_candidates": max_candidates,
        "overflow": max(0, total - max_candidates),
        "truncated": total > max_candidates,
        "by_reason": dict(sorted(Counter(node["reason"] for node in candidates).items())),
        "preview": [
            {key: node[key] for key in ("id", "src", "event", "reason", "anchor_id", "via_id")}
            for node in candidates[:PREVIEW_LIMIT]
        ],
        "note": (
            "Review candidates and write follow-up rules; do not merge automatically. "
            "Only lifecycle endpoints and matching successful logins are inspected. "
            "Zero candidates does not prove complete attack-chain coverage."
        ),
    }
    return candidates[:max_candidates], report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scene")
    parser.add_argument("answer")
    parser.add_argument("--name", default="completion")
    parser.add_argument("--max-candidates", type=int, default=DEFAULT_LIMIT)
    parser.add_argument("--cross-host", action="store_true",
                        help="also surface other hosts carrying the same C2/domain/cert/filename")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", args.name):
        parser.error("--name must be a single filename component of up to 80 characters")
    if args.max_candidates < 1:
        parser.error("--max-candidates must be positive")
    answer = Path(args.answer)
    hits = logkit.WS / "work" / "hits" / (args.name + ".jsonl")
    report_path = logkit.WS / "work" / (args.name + ".report.json")
    for output in (hits, report_path):
        if output.resolve() == answer.resolve() or (
            output.exists() and answer.exists() and output.samefile(answer)
        ):
            parser.error("diagnostic output must not overwrite the input answer")
    try:
        payload = json.loads(answer.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or "physical_id_set" not in payload:
            raise ValueError("answer must contain physical_id_set")
        candidates, report = collect_candidates(args.scene, payload["physical_id_set"], args.max_candidates, args.cross_host)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    report["hits_file"] = str(hits)
    report["report_file"] = str(report_path)
    hits.parent.mkdir(parents=True, exist_ok=True)
    with hits.open("w", encoding="utf-8") as handle:
        for candidate in candidates:
            handle.write(json.dumps(candidate, ensure_ascii=True) + "\n")
    report_path.write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(
        {**report, "preview": report["preview"][:6]},
        ensure_ascii=True, separators=(",", ":"),
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
