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

# raw field name -> normalized name. fields() only reads names listed here (and CONSUMED),
# so `hunt.py schema` can compute exactly which raw fields of a scene are still unmapped.
XML_MAP = {
    "user": ("User", "TargetUserName", "SubjectUserName", "SourceUser"),
    "image": ("Image", "NewProcessName", "ProcessName", "SourceImage", "Application"),
    "cmd": ("CommandLine",),
    "parent": ("ParentImage", "ParentProcessName"),
    "file": ("TargetFilename", "ImageLoaded", "TargetObject"),
    "target_image": ("TargetImage",),
    "target_user": ("TargetOutboundUserName",),
    "src_ip": ("SourceIp", "IpAddress", "SourceAddress", "NetworkAddress"),
    "src_port": ("SourcePort", "IpPort", "NetworkPort"),
    "dst_ip": ("DestinationIp", "DestAddress"),
    "dst_port": ("DestinationPort", "DestPort"),
    "query": ("QueryName",),
    "service": ("ServiceName",),
    "status": ("Status",),
    "proto": ("Protocol",),
    "logon_id": ("TargetLogonId", "SubjectLogonId"),
    "logon_type": ("LogonType",),
    "host_name": ("WorkstationName", "Workstation"),
    "target_host": ("TargetServerName",),
    "granted_access": ("GrantedAccess",),
    "reg_value": ("Details",),
}
ECAR_MAP = {
    "user": ("principal",),
    "src_ip": ("src_ip",),
    "src_port": ("src_port",),
    "dst_ip": ("dst_ip",),
    "dst_port": ("dst_port",),
    "proto": ("protocol",),
    "direction": ("direction",),
    "logon_id": ("logon_id",),
    "session_id": ("session_id",),
    "logon_type": ("session_type",),
    "outcome": ("outcome",),
    "target_pid": ("target_pid",),
    "target_image": ("target_image_path",),
    "granted_access": ("granted_access",),
    "reg_key": ("registry_key",),
    "reg_value": ("registry_value",),
}
ZEEK_MAP = {
    "src_ip": ("id.orig_h",),
    "src_port": ("id.orig_p",),
    "dst_ip": ("id.resp_h", "tx_hosts"),
    "dst_port": ("id.resp_p",),
    "proto": ("proto",),
    "service": ("service",),
    "query": ("query",),
    "uri": ("uri",),
    "method": ("method",),
    "sni": ("server_name", "certificate.subject"),
    "cert_issuer": ("certificate.issuer",),
    "cert_serial": ("certificate.serial",),
    "fingerprint": ("fingerprint",),
    "ua": ("user_agent",),
    "status": ("status_code",),
    "file": ("filename",),
    "mime": ("mime_type",),
    "bytes_out": ("orig_bytes", "request_body_len", "seen_bytes"),
    "bytes_in": ("resp_bytes", "response_body_len"),
    "duration": ("duration",),
    "conn_state": ("conn_state",),
    "qtype": ("qtype_name",),
    "answers": ("answers",),
    "rcode": ("rcode_name",),
    "assigned_addr": ("assigned_addr",),
    "mac": ("mac",),
    "host_name": ("host_name",),
    "machine": ("machine",),
    "compile_ts": ("compile_ts",),
}
CONSUMED = set()
for _t in (XML_MAP, ECAR_MAP, ZEEK_MAP):
    for _names in _t.values():
        CONSUMED.update(_names)
CONSUMED.update({
    # ecar envelope / process fields read explicitly below
    "timestamp_ms", "hostname", "object", "action", "pid", "ppid", "image_path", "parent_image_path",
    "command_line", "file_path", "module_path",
    # XML process ids and time
    "ProcessId", "NewProcessId", "ParentProcessId", "SystemTime",
    # zeek time
    "ts", "host",
})
NORM_KEYS = {"src", "host", "event", "ts", "user", "pid", "ppid", "image", "cmd", "parent", "file",
             "src_ip", "src_port", "dst_ip", "dst_port", "query", "uri", "sni", "status", "ua", "msg",
             "target_pid", "target_image", "target_user", "target_host", "granted_access",
             "logon_id", "session_id", "logon_type", "outcome", "proto", "direction", "service",
             "reg_key", "reg_value", "host_name", "cert_issuer", "cert_serial", "fingerprint",
             "mime", "bytes_out", "bytes_in", "duration", "conn_state", "qtype", "answers", "rcode",
             "assigned_addr", "mac", "machine", "compile_ts", "method"}


def _int(v):
    try:
        return int(v, 16) if isinstance(v, str) and v.lower().startswith("0x") else int(v)
    except (TypeError, ValueError):
        return None


def _apply(out, d, table, ints=()):
    for norm, names in table.items():
        for n in names:
            v = d.get(n)
            if v in (None, "", "-"):
                continue
            out[norm] = _int(v) if norm in ints else v
            break


def _iso(ts):
    try:
        from datetime import datetime
        return datetime.fromisoformat(ts.replace("Z", "+00:00")[:26] + ("+00:00" if ts.endswith("Z") else "")).timestamp()
    except Exception:
        return None


def fields(fp, raw):
    """Parse one record into a flat dict with normalized keys (missing keys are simply absent).

    src    ecar | security | sysmon | zeek:<log> | syslog | web | bash | other
    host   short host name (from the path)          event  ecar OBJECT/ACTION, XML EventID, zeek log name
    ts     epoch seconds (float)                    user, pid, ppid (int), image, cmd, parent, file
    src_ip/src_port, dst_ip/dst_port (int)          query, uri, method, sni, status, ua, msg
    logon_id, session_id, logon_type, outcome      target_pid, target_image, target_user, target_host
    reg_key, reg_value, service, proto             bytes_out/bytes_in, duration, conn_state, mime
    _      every original field, flattened (XML Data Name=value, JSON leaves)
    Never raises; unparseable records give {"src": ..., "host": ..., "msg": raw[:500]}.
    All raw names read here are listed in logkit.CONSUMED; `hunt.py schema <scene>` uses that
    to show which raw fields of a scene are still unmapped.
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
            out.update(src="sysmon" if "sysmon" in name else "security", event=tags.get("EventID", ""), _=d)
            m = _TIME_RE.search(raw)
            if m:
                out["ts"] = _iso(m.group(1))
            _apply(out, d, XML_MAP, ints=("src_port", "dst_port", "pid", "ppid", "target_pid"))
            # backward compatible: Sysmon 8/10 target process also stays in `file`
            if "file" not in out and out.get("target_image"):
                out["file"] = out["target_image"]
            # 4688: ProcessId is the CREATOR (= parent) of NewProcessId
            ppid_src = ("ParentProcessId", "ProcessId") if out["event"] == "4688" else ("ParentProcessId",)
            for key, src in (("pid", ("NewProcessId", "ProcessId", "ProcessID")),
                             ("ppid", ppid_src), ("target_pid", ("TargetProcessId",))):
                for k in src:
                    v = _int(d.get(k))
                    if v is not None:
                        out[key] = v
                        break
        elif name.endswith(".json"):
            d = dict(_flat(json.loads(raw)))
            out["_"] = d
            if "object" in d and "action" in d:          # eCAR
                obj, act = d.get("object"), d.get("action")
                out.update(src="ecar", event=f"{obj}/{act}")
                if d.get("timestamp_ms") not in (None, ""):
                    out["ts"] = _int(d["timestamp_ms"]) / 1000.0 if _int(d["timestamp_ms"]) else None
                _apply(out, d, ECAR_MAP, ints=("pid", "ppid", "dst_port", "src_port",
                                               "target_pid", "bytes_out", "bytes_in"))
                for key, src in (("pid", ("pid",)), ("ppid", ("ppid",))):
                    v = _int(d.get(src[0]))
                    if v is not None:
                        out[key] = v
                out["image"] = d.get("image_path")
                out["cmd"] = d.get("command_line")
                out["parent"] = d.get("parent_image_path")
                out["file"] = d.get("file_path") or d.get("module_path")
                if obj == "REGISTRY":
                    out["reg_key"] = d.get("registry_key")
                    out["reg_value"] = d.get("registry_value") or d.get("registry_data")
            else:                                        # Zeek
                log = name[:-5]
                out.update(src="zeek:" + log, event=log)
                if d.get("ts") not in (None, ""):
                    try:
                        out["ts"] = float(d["ts"])
                    except (TypeError, ValueError):
                        pass
                _apply(out, d, ZEEK_MAP, ints=("bytes_out", "bytes_in"))
                out["query"] = out.get("query") or d.get("host")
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
                out.update(src_ip=m.group(1), uri=m.group(4), status=m.group(5), ua=m.group(8))
            else:
                out["msg"] = raw[:500]
        else:
            out.update(src="other", msg=raw[:500])
    except Exception:
        out.setdefault("src", "other")
        out["msg"] = raw[:500]
    return {k: v for k, v in out.items() if v not in (None, "", "-", [], {})}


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
