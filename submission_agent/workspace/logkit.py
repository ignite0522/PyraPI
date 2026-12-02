#!/usr/bin/env python3
"""logkit: index-aware record access across ALL scenes of the workspace.

Every scene lives in scenes/<scene>/ with Label_Index.json and data/.
Record numbering follows the scorer exactly: JSONL/text = line number,
XML = N-th <Event>, bash_history = N-th "#timestamp + commands" group.

Import from your own scripts:
    import sys; sys.path.insert(0, "/path/to/workspace")   # or run from the workspace
    import logkit
    for scene in logkit.scenes():
        for fp in logkit.files(scene):
            for rid, n, raw in logkit.iter_records(scene, fp):
                ...

CLI:
    python3 logkit.py scenes                       # list scenes with record counts
    python3 logkit.py files  <scene>               # files of a scene with record counts
    python3 logkit.py record <scene> <ID> [...] [--raw]  # compact view (--raw: full text)
    logkit.brief(raw)                              # compact one-line view (in scripts)
    logkit.fields(fp, raw)                         # parsed + normalized fields (in scripts)
    python3 logkit.py id     <scene> <filepath> <N># ID of the N-th record of a file
"""
import json
import os
import re
import sys
from pathlib import Path

WS = Path(os.environ.get("PYRAPI_WS", Path(__file__).resolve().parent))
SCENES_DIR = WS / "scenes"

_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.S)
_BASH_TS = re.compile(r"#\d+")
_index_cache = {}
_reverse_cache = {}


def scenes():
    """Sorted scene names."""
    return sorted(p.name for p in SCENES_DIR.iterdir()
                  if (p / "Label_Index.json").exists())


def index(scene):
    """{record_id: {"filepath": ..., "linenumber": ...}} for one scene."""
    if scene not in _index_cache:
        _index_cache[scene] = json.loads(
            (SCENES_DIR / scene / "Label_Index.json").read_text(encoding="utf-8"))
    return _index_cache[scene]


def reverse_index(scene):
    """{(filepath, linenumber): record_id} for one scene."""
    if scene not in _reverse_cache:
        _reverse_cache[scene] = {(v["filepath"], int(v["linenumber"])): k
                                 for k, v in index(scene).items()}
    return _reverse_cache[scene]


def drop_cache(scene=None):
    """Free memory held for one scene (or all) once you are done with it."""
    for cache in (_index_cache, _reverse_cache):
        if scene is None:
            cache.clear()
        else:
            cache.pop(scene, None)


def files(scene):
    """Sorted filepaths (relative, starting with data/) referenced by a scene."""
    return sorted({v["filepath"] for v in index(scene).values()})


def records(scene, filepath):
    """Yield (n, raw) for every record of a file, 1-based, scorer-compatible."""
    p = SCENES_DIR / scene / filepath
    name = p.name
    if name.endswith(".xml"):
        text = p.read_text(encoding="utf-8", errors="replace")
        for n, m in enumerate(_EVENT_RE.finditer(text), 1):
            yield n, m.group(0)
    elif name.endswith(".bash_history"):
        cur, n = None, 0
        with p.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\r\n")
                if _BASH_TS.fullmatch(line):
                    if cur is not None:
                        n += 1
                        yield n, "\n".join(cur)
                    cur = [line]
                elif cur is not None:
                    cur.append(line)
        if cur is not None:
            yield n + 1, "\n".join(cur)
    else:
        with p.open(encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                yield n, line.rstrip("\r\n")


def iter_records(scene, filepath):
    """Yield (record_id, n, raw); records absent from the index are skipped."""
    rev = reverse_index(scene)
    for n, raw in records(scene, filepath):
        rid = rev.get((filepath, n))
        if rid is not None:
            yield rid, n, raw


_DATA_RE = re.compile(r'<Data Name="([^"]+)"\s*>(.*?)</Data>', re.S)
_TAG_RE = re.compile(r"<(EventID|Computer)>\s*([^<]*?)\s*</")
_GUIDISH = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\}?$")
_NOISE_KEYS = {"id", "objectID", "actorID", "timestamp_ms", "ts", "uid", "tid", "fuid",
               "ProcessGuid", "ParentProcessGuid", "LogonGuid", "UtcTime", "Hashes", "RuleName",
               "SubjectUserSid", "TargetUserSid", "SubjectLogonId", "TargetLogonId"}


def _flat(obj, prefix=""):
    for k, v in obj.items():
        if isinstance(v, dict):
            yield from _flat(v, "")
        else:
            yield prefix + k, v


def brief(raw, width=400):
    """Compact one-line view of a record: drops GUIDs, ids and timestamps, keeps the content."""
    pairs = None
    if raw.lstrip().startswith("<Event"):
        pairs = _TAG_RE.findall(raw) + [(k, v.strip()) for k, v in _DATA_RE.findall(raw)]
    elif raw.lstrip().startswith("{"):
        try:
            pairs = list(_flat(json.loads(raw)))
        except ValueError:
            pairs = None
    if pairs is None:
        text = raw
    else:
        text = " ".join(f"{k}={v}" for k, v in pairs
                        if k not in _NOISE_KEYS and v not in ("", "-", None, [], {})
                        and not (isinstance(v, str) and _GUIDISH.match(v)))
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= width else text[:width] + "…"


# ----------------------------------------------------------------- normalized fields
_SYSLOG_RE = re.compile(r"^<\d+>\d?\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s*(.*)$")
_WEB_RE = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
_TIME_RE = re.compile(r'SystemTime="([^"]+)"')


def _iso(ts):
    try:
        from datetime import datetime
        return datetime.fromisoformat(ts.replace("Z", "+00:00")[:26] + ("+00:00" if ts.endswith("Z") else "")).timestamp()
    except Exception:
        return None


def fields(fp, raw):
    """Parse one record into a flat dict with normalized keys (missing keys are simply absent):

    src    ecar | security | sysmon | zeek:<log> | syslog | web | bash | other
    host   short host name (from the path)          event  ecar OBJECT/ACTION, XML EventID, zeek log name
    ts     epoch seconds (float)                    user, pid, ppid (int), image, cmd, parent, file
    src_ip, dst_ip, dst_port (int)                  query, uri, sni, status, ua, msg (syslog program: message)
    _      every original field, flattened (XML Data Name=value, JSON leaves)
    Never raises; unparseable records give {"src": ..., "host": ..., "msg": raw[:500]}.
    """
    parts = fp.split("/")
    name = parts[-1]
    host = (parts[-2] if len(parts) >= 2 else "").split(".")[0]
    if name.endswith(".bash_history") and len(parts) >= 3:
        host = parts[-3].split(".")[0]
    out = {"host": host}
    try:
        if name.endswith(".xml"):
            d = {k: v.strip() for k, v in _DATA_RE.findall(raw)}
            tags = dict(_TAG_RE.findall(raw))
            eid = tags.get("EventID", "")
            out.update(src="sysmon" if "sysmon" in name else "security", event=eid, _=d)
            m = _TIME_RE.search(raw)
            if m:
                out["ts"] = _iso(m.group(1))
            out["user"] = d.get("User") or d.get("TargetUserName") or d.get("SubjectUserName")
            out["image"] = (d.get("Image") or d.get("NewProcessName") or d.get("ProcessName")
                            or d.get("SourceImage"))
            out["cmd"] = d.get("CommandLine")
            out["parent"] = d.get("ParentImage") or d.get("ParentProcessName")
            out["file"] = (d.get("TargetFilename") or d.get("ImageLoaded") or d.get("TargetObject")
                           or d.get("TargetImage"))
            out["src_ip"] = d.get("SourceIp") or d.get("IpAddress")
            out["dst_ip"] = d.get("DestinationIp")
            out["dst_port"] = d.get("DestinationPort")
            out["query"] = d.get("QueryName")
            for key, src in (("pid", ("NewProcessId", "ProcessId")), ("ppid", ("ParentProcessId", "ProcessId"))):
                for k in src:
                    v = d.get(k)
                    if v:
                        try:
                            out[key] = int(v, 16) if v.lower().startswith("0x") else int(v)
                        except ValueError:
                            pass
                        break
            if eid != "4688":
                out.pop("ppid", None) if "ParentProcessId" not in d else None
        elif name.endswith(".json"):
            d = dict(_flat(json.loads(raw)))
            out["_"] = d
            if "object" in d and "action" in d:
                out.update(src="ecar", event=f"{d.get('object')}/{d.get('action')}")
                if d.get("timestamp_ms"):
                    out["ts"] = float(d["timestamp_ms"]) / 1000.0
                out["user"] = d.get("principal") or d.get("user")
                for k in ("pid", "ppid", "dst_port"):
                    if d.get(k) not in (None, ""):
                        try:
                            out[k] = int(d[k])
                        except (TypeError, ValueError):
                            pass
                out["image"] = d.get("image_path")
                out["cmd"] = d.get("command_line")
                out["parent"] = d.get("parent_image_path")
                out["file"] = d.get("file_path") or d.get("module_path") or d.get("key")
                out["src_ip"] = d.get("src_ip")
                out["dst_ip"] = d.get("dst_ip")
            else:
                out.update(src="zeek:" + name[:-5], event=name[:-5])
                if d.get("ts") is not None:
                    try:
                        out["ts"] = float(d["ts"])
                    except (TypeError, ValueError):
                        pass
                out["src_ip"] = d.get("id.orig_h")
                out["dst_ip"] = d.get("id.resp_h")
                if d.get("id.resp_p") is not None:
                    out["dst_port"] = d.get("id.resp_p")
                out["query"] = d.get("query") or d.get("host")
                out["uri"] = d.get("uri")
                out["sni"] = d.get("server_name") or d.get("certificate.subject")
                out["ua"] = d.get("user_agent")
                out["status"] = d.get("status_code")
        elif name.endswith(".bash_history"):
            lines = raw.split("\n")
            out.update(src="bash", event="cmd", user=name[: -len(".bash_history")],
                       cmd="; ".join(lines[1:]))
            try:
                out["ts"] = float(lines[0].lstrip("#"))
            except ValueError:
                pass
        elif "syslog" in name:
            m = _SYSLOG_RE.match(raw)
            out.update(src="syslog", event="syslog")
            if m:
                out["ts"] = _iso(m.group(1))
                out["msg"] = f"{m.group(3)}: {m.group(5)}"
            else:
                out["msg"] = raw[:500]
        elif "access" in name:
            m = _WEB_RE.match(raw)
            out.update(src="web", event="http")
            if m:
                try:
                    from datetime import datetime
                    out["ts"] = datetime.strptime(m.group(3), "%d/%b/%Y:%H:%M:%S %z").timestamp()
                except ValueError:
                    pass
                out.update(src_ip=m.group(1), user=None if m.group(2) == "-" else m.group(2),
                           uri=m.group(4), status=m.group(5), ua=m.group(8))
            else:
                out["msg"] = raw[:500]
        else:
            out.update(src="other", msg=raw[:500])
    except Exception:
        out.setdefault("src", "other")
        out["msg"] = raw[:500]
    if isinstance(out.get("dst_port"), str):
        try:
            out["dst_port"] = int(out["dst_port"])
        except ValueError:
            pass
    return {k: v for k, v in out.items() if v not in (None, "", "-")}


def record(scene, rid):
    """Raw text of one record by ID (None if unknown)."""
    return records_by_id(scene, [rid]).get(rid)


def records_by_id(scene, rids):
    """{record_id: raw} for many IDs, reading each underlying file only once."""
    idx = index(scene)
    wanted = {}
    for rid in rids:
        entry = idx.get(rid)
        if entry:
            wanted.setdefault(entry["filepath"], {})[int(entry["linenumber"])] = rid
    out = {}
    for filepath, by_n in wanted.items():
        last = max(by_n)
        for n, raw in records(scene, filepath):
            if n in by_n:
                out[by_n[n]] = raw
            if n >= last:
                break
    return out


def _cli(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = argv[0]
    if cmd == "scenes":
        for s in scenes():
            print(f"{len(index(s)):>8}  {s}")
            drop_cache(s)
        return 0
    if cmd == "files" and len(argv) == 2:
        counts = {}
        for v in index(argv[1]).values():
            counts[v["filepath"]] = counts.get(v["filepath"], 0) + 1
        for fp in sorted(counts):
            print(f"{counts[fp]:>8}  {fp}")
        print(f"{sum(counts.values()):>8}  TOTAL")
        return 0
    if cmd == "record" and len(argv) >= 3:
        full = "--raw" in argv
        argv = [x for x in argv if x != "--raw"]
        scene = argv[1]
        found = records_by_id(scene, argv[2:])
        for rid in argv[2:]:
            entry = index(scene).get(rid)
            if not entry:
                print(f"=== {rid} UNKNOWN_ID in {scene}")
                continue
            print(f"=== {rid} | {entry['filepath']}:{entry['linenumber']}")
            raw = found.get(rid) or ""
            print(raw[:3000] if full else brief(raw, 600))
        return 0
    if cmd == "id" and len(argv) == 4:
        print(reverse_index(argv[1]).get((argv[2], int(argv[3]))) or "NOT_INDEXED")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(_cli(sys.argv[1:]))
    except BrokenPipeError:
        raise SystemExit(0)
