"""DataCon APT track agent: multi-source log attack-chain detection.

Rules + graph analysis backbone, plus optional LLM rule induction, broad
candidate triage, cross-scene rule bank and precision review. Stdlib only.
"""
from __future__ import annotations

import sys

D = sys.modules[__name__]


import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

# ----------------------------------------------------------------------------
# parsing helpers


def parse_iso(ts: str) -> float | None:
    if not ts:
        return None
    try:
        s = ts.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        # strip >6 fractional digits
        m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(.*)", s)
        if m:
            frac = (m.group(2) or "")[:7]
            s = m.group(1) + frac + m.group(3)
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def xml_fields(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r'<Data Name="([^"]+)">(.*?)</Data>', text, re.S):
        val = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        out[m.group(1)] = val
    return out


def xml_sys(text: str, tag: str) -> str | None:
    m = re.search(rf"<{tag}>([^<]*)</{tag}>", text)
    return m.group(1).strip() if m else None


# ----------------------------------------------------------------------------
# event construction

KIND_MAP_ECAR = {
    ("PROCESS", "CREATE"), ("PROCESS", "TERMINATE"),
    ("FILE", "CREATE"), ("FILE", "READ"), ("FILE", "WRITE"), ("FILE", "DELETE"),
    ("MODULE", "LOAD"), ("FLOW", "CONNECT"),
    ("USER_SESSION", "LOGIN"), ("USER_SESSION", "LOGOUT"),
    ("REGISTRY", "SET"), ("SERVICE", "CREATE"),
}

SECURITY_KEEP = {4624, 4625, 4634, 4647, 4648, 4672, 4688, 4689, 4697, 4720, 4722, 4728, 4732, 7045}


def make_ecar(pid, j):
    props = j.get("properties") or {}
    return {
        "id": pid, "kind": "ecar",
        "etype": f"{j.get('object')}/{j.get('action')}",
        "host": j.get("hostname") or "",
        "ts": (j.get("timestamp_ms") or 0) / 1000.0,
        "pid": j.get("pid"), "ppid": j.get("ppid"),
        "user": j.get("principal") or props.get("user") or "",
        "image": props.get("image_path") or "",
        "parent": props.get("parent_image_path") or "",
        "cmd": props.get("command_line") or "",
        "file": props.get("file_path") or "",
        "dst_ip": props.get("dst_ip") or "",
        "dst_port": props.get("dst_port") or "",
        "src_ip": props.get("src_ip") or "",
        "session": props.get("session_id") or "",
        "logon_id": props.get("logon_id") or "",
        "logon_type": str(props.get("logon_type") or ""),
        "outcome": props.get("outcome") or "",
    }


def make_sysmon(pid, host, ev, fields, ts):
    eid = int(xml_sys(ev, "EventID") or 0)
    ipid = fields.get("ProcessId")
    try:
        ipid = int(ipid) if ipid not in (None, "-") else None
    except ValueError:
        ipid = None
    def g(*names):
        for n in names:
            if fields.get(n):
                return fields[n]
        return ""
    return {
        "id": pid, "kind": "sysmon", "etype": f"sysmon{eid}",
        "host": host, "ts": ts or 0.0, "pid": ipid,
        "ppid": None,
        "user": g("User"),
        "image": g("Image"),
        "parent": g("ParentImage"),
        "cmd": g("CommandLine"),
        "file": g("TargetFilename"),
        "dst_ip": g("DestinationIp"),
        "dst_port": g("DestinationPort"),
        "src_ip": g("SourceIp"),
        "evid": eid,
        "target": fields.get("TargetImage", ""),
        "granted": fields.get("GrantedAccess", ""),
    }


def make_security(pid, host, ev, fields, ts):
    eid = int(xml_sys(ev, "EventID") or 0)
    def hx(name):
        v = fields.get(name)
        try:
            return int(v, 16) if v else None
        except ValueError:
            return None
    if eid == 4688:
        p = hx("NewProcessId"); pp = hx("ProcessId")
        image = fields.get("NewProcessName", ""); cmd = fields.get("CommandLine", "")
        user = fields.get("SubjectUserName", "")
    elif eid == 4689:
        p = hx("ProcessId"); pp = None
        image = fields.get("ProcessName", ""); cmd = ""
        user = fields.get("SubjectUserName", "")
    elif eid in (4624, 4625):
        p = hx("ProcessId"); pp = None
        image = fields.get("ProcessName", ""); cmd = ""
        user = fields.get("TargetUserName", "")
    else:
        p = hx("ProcessId"); pp = None
        image = fields.get("Image", "") or fields.get("ServiceName", "")
        cmd = ""
        user = fields.get("SubjectUserName", "") or fields.get("TargetUserName", "")
    return {
        "id": pid, "kind": "security", "etype": f"security{eid}",
        "host": host, "ts": ts or 0.0, "pid": p, "ppid": pp,
        "user": user, "image": image, "parent": "",
        "cmd": cmd, "file": "", "dst_ip": fields.get("IpAddress", "") or "",
        "dst_port": fields.get("IpPort", "") or "", "src_ip": "",
        "evid": eid,
    }


SYSLOG_RE = re.compile(r"^<(\d+)>1 (\S+) (\S+) (\S+) (\d+) \S+ ?(.*)$")


def make_syslog(pid, line):
    m = SYSLOG_RE.match(line)
    if not m:
        return {"id": pid, "kind": "syslog", "etype": "syslog", "host": "", "ts": 0.0,
                "msg": line, "pid": None, "user": "", "cmd": line, "image": "", "file": "",
                "dst_ip": "", "dst_port": "", "src_ip": "", "parent": ""}
    ts = parse_iso(m.group(2)) or 0.0
    host = m.group(3); prog = m.group(4); msg = m.group(6)
    user = ""
    um = re.search(r"(?:for user |user=|user=)([A-Za-z0-9._-]+)", msg)
    if um:
        user = um.group(1)
    return {"id": pid, "kind": "syslog", "etype": f"syslog/{prog}", "host": host,
            "ts": ts, "msg": msg, "prog": prog, "pid": None, "user": user,
            "cmd": msg, "image": "", "file": "", "dst_ip": "", "dst_port": "",
            "src_ip": "", "parent": ""}


def make_zeek(pid, j):
    ts = float(j.get("ts") or 0.0)
    orig = j.get("id.orig_h") or ""
    resp = j.get("id.resp_h") or ""
    return {"id": pid, "kind": "zeek", "etype": "zeek", "host": "", "ts": ts,
            "pid": None, "user": "", "image": "", "parent": "", "cmd": "",
            "file": "", "dst_ip": resp, "dst_port": j.get("id.resp_p") or "",
            "src_ip": orig, "uid": j.get("uid") or "", "fuid": j.get("fuid") or "",
            "conn_uids": j.get("conn_uids") or [], "j": j}


def make_web(pid, host, line):
    """Parse a web access log line (common/combined format) into an event."""
    m = re.match(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"', line)
    path = ""; status = ""; ua = ""; ts = 0.0
    try:
        ts = __import__("datetime").datetime.strptime(m.group(2).split()[0], "%d/%b/%Y:%H:%M:%S").timestamp() if m else 0.0
    except Exception:
        ts = 0.0
    if m:
        req = m.group(3)
        parts = req.split()
        path = parts[1] if len(parts) > 1 else req
        status = m.group(4)
        ua = m.group(7)
    return {"id": pid, "kind": "web", "etype": "web", "host": host, "ts": ts,
            "pid": None, "user": "", "image": "", "parent": "", "cmd": "",
            "file": path, "dst_ip": "", "dst_port": "", "src_ip": "",
            "method_path": path, "status": status, "ua": ua, "raw": line}


def make_bash(pid, host, user, ts, cmd):
    return {"id": pid, "kind": "bash", "etype": "bash", "host": host, "ts": ts or 0.0,
            "pid": None, "user": user, "image": "", "parent": "", "cmd": cmd,
            "file": "", "dst_ip": "", "dst_port": "", "src_ip": ""}


# ----------------------------------------------------------------------------
# scene loading

def load_scene(index_path: Path, data_dir: Path):
    index = json.loads(index_path.read_text())
    by_file: dict[str, dict[int, str]] = defaultdict(dict)
    for physical_id, e in index.items():
        by_file[e["filepath"]][int(e["linenumber"])] = physical_id

    events = []
    for filepath, line2id in by_file.items():
        p = data_dir / filepath[len("data/"):] if filepath.startswith("data/") else data_dir / filepath
        name = p.name
        if name == "ecar.json":
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for ln, pid in line2id.items():
                if ln - 1 >= len(lines):
                    continue
                try:
                    j = json.loads(lines[ln - 1])
                except Exception:
                    continue
                key = (j.get("object"), j.get("action"))
                if key in KIND_MAP_ECAR or j.get("object") in ("PROCESS", "FILE", "MODULE", "FLOW", "USER_SESSION", "SERVICE", "REGISTRY"):
                    events.append(make_ecar(pid, j))
        elif name.endswith(".xml"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            blocks = re.findall(r"<Event\b.*?</Event>", text, re.S)
            is_security = "windows_event_security" in name
            for ln, pid in line2id.items():
                if ln - 1 >= len(blocks):
                    continue
                ev = blocks[ln - 1]
                fields = xml_fields(ev)
                host = xml_sys(ev, "Computer") or ""
                mt = re.search(r'<TimeCreated SystemTime="([^"]+)"', ev)
                ts = (parse_iso(mt.group(1)) if mt else None) or 0.0
                if is_security:
                    eid = int(xml_sys(ev, "EventID") or 0)
                    if eid not in SECURITY_KEEP:
                        continue
                    events.append(make_security(pid, host, ev, fields, ts))
                else:
                    eid = int(xml_sys(ev, "EventID") or 0)
                    if eid not in (1, 3, 5, 7, 8, 10, 11, 12, 13, 22, 25, 6, 9, 15):
                        continue
                    events.append(make_sysmon(pid, host, ev, fields, ts))
        elif name.endswith(".bash_history"):
            host = filepath.split("/")[1] if filepath.startswith("data/") else ""
            user = name[: -len(".bash_history")]
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            recs = []
            cur = None
            for line in lines:
                if re.fullmatch(r"#\d+", line):
                    if cur is not None:
                        recs.append(cur)
                    cur = [line]
                elif cur is not None:
                    cur.append(line)
            if cur is not None:
                recs.append(cur)
            for ln, pid in line2id.items():
                if ln - 1 >= len(recs):
                    continue
                rec = recs[ln - 1]
                ts = int(rec[0][1:]) if rec and rec[0].startswith("#") else 0
                events.append(make_bash(pid, host, user, ts, "\n".join(rec[1:])))
        elif name.endswith(".log"):
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for ln, pid in line2id.items():
                if ln - 1 >= len(lines):
                    continue
                line = lines[ln - 1]
                if "syslog" in name or re.match(r"^<\d+>1 ", line):
                    events.append(make_syslog(pid, line))
                elif "web" in name or re.match(r'^\S+ \S+ \S+ \[', line):
                    host = filepath.split("/")[1].split(".")[0] if filepath.startswith("data/") else ""
                    events.append(make_web(pid, host, line))
        elif name.endswith(".json"):
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for ln, pid in line2id.items():
                if ln - 1 >= len(lines):
                    continue
                try:
                    j = json.loads(lines[ln - 1])
                except Exception:
                    continue
                if all(k in j for k in ("ts",)):
                    events.append(make_zeek(pid, j))
    return events


# ----------------------------------------------------------------------------
# detection

WIN_SYSTEM = re.compile(r"^c:\\windows\\(system32|syswow64|winsxs|microsoft\.net|servicing|assembly|systemresources)\\", re.I)
WIN_PROGRAM = re.compile(r"^c:\\program files( \(x86\))?\\", re.I)
LINUX_SHELLS = {"bash", "sh", "dash", "zsh", "login", "systemd"}
SAFE_LINUX_TOOLS = set("""
ls cat grep head tail awk sed cut sort uniq wc tr find xargs date hostname uname pwd id whoami who w last
ps top df du free uptime stat file less more vi vim nano emacs git make gcc g++ cargo npm node python3 python
curl wget ssh scp sftp rsync tar gzip zip unzip docker kubectl systemctl journalctl loginctl run-parts
ss ip ping dig nslookup mount umount chmod chown cp mv rm mkdir rmdir ln touch tee sleep echo printf env
true false test basename dirname readlink realpath which whereis useradd userdel groupadd passwd su sudo
apt dpkg snap crontab at atd logrotate updatedb mandb mandb systemd-tmpfiles systemd-journald systemd-logind
sshd sshd-session cron rsyslogd dbus-daemon polkitd sa1 debian-sa1 sysstat shuf hexdump od xxd base64 md5sum
sha256sum install ldconfig getent getfacl setfacl acl kill killall pkill pgrep nohup setsid timeout watch
firefox thunderbird groups hostnamectl nmcli pkcon users pt-query-digest code resolvectl systemd-resolve
fstrim timedatectl apt apt-get dpkg-reconfigure runuser chage chpasswd expiry faillock lastlog pam_tally2
""".split())

WIN_MODULE_HIJACK = {"version.dll", "winmm.dll", "dbghelp.dll", "dbgcore.dll", "cryptbase.dll",
                     "cryptsp.dll", "dwmapi.dll", "msimg32.dll", "profapi.dll", "secur32.dll",
                     "userenv.dll", "uxtheme.dll", "wtsapi32.dll", "netapi32.dll", "samlib.dll",
                     "sspisrv.dll", "schannel.dll", "comctl32.dll", "mpr.dll", "wevtapi.dll"}


def basename(path: str) -> str:
    return re.split(r"[\\/]", path)[-1].lower()


def is_external_ip(ip: str) -> bool:
    if not ip:
        return False
    if ip in ("-", "0.0.0.0", "::", "::1"):
        return False
    if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("127."):
        return False
    if ip.startswith("172."):
        try:
            if 16 <= int(ip.split(".")[1]) <= 31:
                return False
        except Exception:
            pass
    if ip.startswith("169.254.") or ip.startswith("fe80:") or ip.startswith("fc") or ip.startswith("fd"):
        return False
    if re.match(r"^(22[4-9]|23\d|24\d|25[0-5])\.", ip):
        return False
    return True


def host_base(e):
    return (e.get("host") or "").split(".")[0].lower()


def build_graph(events):
    nodes = {}
    parent = {}
    for e in events:
        if e["kind"] != "ecar" or e["etype"] != "PROCESS/CREATE":
            continue
        h = host_base(e)
        if not h or e.get("pid") is None:
            continue
        key = (h, e["pid"])
        cur = nodes.get(key)
        if cur is None or (not cur.get("cmd") and e.get("cmd")):
            nodes[key] = {"image": e["image"], "cmd": e["cmd"], "parent_image": e["parent"],
                          "ppid": e.get("ppid"), "user": e.get("user"), "ts": e["ts"], "id": e["id"]}
        if e.get("ppid") is not None:
            parent[key] = (h, e["ppid"])
    events_by_key = defaultdict(list)
    for e in events:
        if e.get("pid") is None or not e.get("host"):
            continue
        events_by_key[(host_base(e), e["pid"])].append(e)
    return nodes, parent, events_by_key


APP_VENDOR = re.compile(
    r"\\appdata\\(local|roaming)\\(postman|slack|zoom|microsoft|google|mozilla|dropbox|spotify|teams|"
    r"code|discord|notion|1password|adobe|jetbrains|oracle|steam|obs|vlc|7-zip|git|pip|npm|nuget)\\",
    re.I,
)
INSTALLER = re.compile(r"(setup|installer|updater|update|install|msiexec|_setup|kb\d+)", re.I)
ATTACK_CMD = [
    (re.compile(r"copy\s+/y\b.*\\windows\\(system32|syswow64|adfs|systemresources)\\", re.I), "copy2sys", 5),
    (re.compile(r"copy\s+/?y?\b.*\\(windows|program files)\\adfs\\", re.I), "copy_adfs", 5),
    (re.compile(r"powershell(\.exe)?.*(-enc\b|-encodedcommand\b|downloadstring|invoke-expression|\biex\b)", re.I), "ps_enc", 3),
    (re.compile(r"mshta(\.exe)?\s+(https?|\\\\|c:\\users)", re.I), "mshta", 4),
    (re.compile(r"reg\s+add\b.*\\currentversion\\run", re.I), "runkey", 4),
    (re.compile(r"schtasks(\.exe)?\s+/create", re.I), "schtask", 3),
    (re.compile(r"sc(\.exe)?\s+create", re.I), "svc", 3),
    (re.compile(r"wmic\s+process\s+call\s+create", re.I), "wmic", 4),
    (re.compile(r"certutil(\.exe)?\s+-urlcache", re.I), "certutil", 4),
    (re.compile(r"cmd(\.exe)?\s+/[dsc]+\s+.*\\users\\[^\\]+\\(downloads|desktop|public)\\.*\.(cmd|bat|vbs|ps1|js|exe)", re.I), "cmd_user_script", 4),
    (re.compile(r"cmd(\.exe)?\s+/[dsc]+\s+.*\\(templates|startup|programdata)\\.*\.(cmd|bat|vbs|ps1|js|exe)", re.I), "cmd_persist_script", 4),
    (re.compile(r"show\s+configuration", re.I), "show_config", 1),
    (re.compile(r"java\s+-jar\s+\S+\s+--target\s+([A-Za-z0-9_.-]+)", re.I), "jar_target", 1),
]
STRONG_CMD = {"copy2sys", "copy_adfs", "cmd_user_script", "cmd_persist_script", "mshta", "runkey", "wmic", "certutil"}


def ip_literal(s):
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s or ""))


class Analyzer:
    def __init__(self, events, model_rules=None):
        self.events = events
        self.nodes, self.parent, self.ev_key = build_graph(events)
        self.children = defaultdict(list)
        for key, p in self.parent.items():
            if p in self.nodes:
                self.children[p].append(key)
        self.img_counts = Counter(v["image"].lower() for v in self.nodes.values() if v["image"].startswith("/"))
        self.cert_ip_ips = set()
        for e in events:
            if e["kind"] == "zeek":
                j = e.get("j") or {}
                m = re.match(r"^CN=(\d{1,3}(?:\.\d{1,3}){3})$", j.get("certificate.subject") or "")
                if m:
                    self.cert_ip_ips.add(m.group(1))
        self._memo = {}
        self.model_rules = model_rules or {}
        self.hijack_names = set(D.WIN_MODULE_HIJACK)
        self._m_rules = {"img": [], "cmd": [], "benign": []}
        for key, dst in (("suspicious_image_patterns", "img"),
                         ("suspicious_cmd_patterns", "cmd"),
                         ("benign_noise_patterns", "benign")):
            for pat in (self.model_rules.get(key) or []):
                try:
                    self._m_rules[dst].append(re.compile(str(pat), re.I))
                except re.error:
                    pass
        for name in (self.model_rules.get("hijack_module_names") or []):
            self.hijack_names.add(str(name).lower())
        try:
            self.rare_max = int(self.model_rules.get("rare_binary_max_count", 2) or 2)
        except Exception:
            self.rare_max = 2
        self.rare_max = min(5, max(1, self.rare_max))

    def subtree(self, key):
        if key in self._memo:
            return self._memo[key]
        out = [key]
        for c in self.children.get(key, []):
            out.extend(self.subtree(c))
        self._memo[key] = out
        return out

    def writable_strong(self, path):
        p = (path or "").lower()
        if not p or APP_VENDOR.search(p):
            return False
        if re.search(r"\\users\\[^\\]+\\(downloads|desktop|public)\\", p):
            return True
        if re.search(r"\\appdata\\roaming\\microsoft\\windows\\(templates|startup)\\", p):
            return True
        if re.search(r"\\(programdata|windows\\temp)\\", p) and not INSTALLER.search(D.basename(p)):
            return True
        if re.search(r"\\users\\[^\\]+\\appdata\\local\\temp\\", p) and not INSTALLER.search(D.basename(p)):
            return True
        return False

    def rare_linux_bin(self, node):
        img = (node.get("image") or "").lower()
        if not img.startswith("/"):
            return False
        if img.startswith(("/usr/lib/", "/lib/", "/usr/share/", "/usr/libexec/")):
            return False
        if re.search(r"go-build|\.cache|/cache/", img):
            return False
        par = D.basename(node.get("parent_image") or "").lower()
        base = D.basename(img)
        return par in D.LINUX_SHELLS and base not in D.SAFE_LINUX_TOOLS and self.img_counts[img] <= self.rare_max

    def score(self, key):
        members = self.subtree(key)
        evs = []
        for m in members:
            evs.extend(self.ev_key.get(m, ()))
        feats = {}
        score = 0.0
        root = self.nodes.get(key) or {}
        img = (root.get("image") or "").lower()
        base = D.basename(img)
        par = D.basename(root.get("parent_image") or "").lower()
        if img:
            if "\\" in img:
                if self.writable_strong(img) and base.endswith((".exe", ".dll", ".scr", ".vbs", ".bat", ".cmd", ".ps1", ".js")):
                    score += 5; feats["root_writable"] = img[-70:]
            else:
                if re.match(r"^/(tmp|var/tmp|dev/shm|home|root)/", img) and not re.search(r"go-build|\.cache", img):
                    score += 3.5; feats["root_tmp"] = img
                elif img.startswith("/usr/local/") and base not in D.SAFE_LINUX_TOOLS:
                    score += 3; feats["root_local"] = img
        seen = set()
        for e in evs:
            c = e.get("cmd") or ""
            for pat, name, w in ATTACK_CMD:
                if name in seen:
                    continue
                m = pat.search(c)
                if m:
                    seen.add(name); score += w
                    feats.setdefault("cmd", set()).add(name)
                    if name == "jar_target":
                        tok = m.group(1)
                        if "." not in tok and not ip_literal(tok):
                            score += 2; feats["jar_nontarget"] = tok
            im = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", c)
            if im and D.is_external_ip(im.group(1)) and "cmd_ip" not in seen:
                seen.add("cmd_ip"); score += 2; feats["cmd_ip"] = 1
        mod = 0
        for e in evs:
            if e["kind"] == "ecar" and e["etype"] == "MODULE/LOAD" and e.get("file") and "\\" in e["file"]:
                f = e["file"].lower()
                if D.WIN_SYSTEM.match(f) or D.WIN_PROGRAM.match(f):
                    continue
                same_dir = e.get("image") and f.rsplit("\\", 1)[0] == e["image"].lower().rsplit("\\", 1)[0]
                if D.basename(f) in self.hijack_names:
                    mod += 3
                elif same_dir:
                    mod += 1
        if mod:
            score += min(8, 2.0 * mod); feats["mod"] = mod
        sys7 = sum(1 for e in evs if e["kind"] == "sysmon" and e.get("evid") == 7)
        if sys7:
            score += min(1.5, 0.5 * sys7); feats["sysmon7"] = sys7
        drops = 0
        for e in evs:
            if e["kind"] == "ecar" and e["etype"] == "FILE/CREATE" and e.get("file"):
                f = e["file"].lower()
                if self.writable_strong(f) and re.search(r"\.(exe|dll|vbs|bat|cmd|ps1|js|scr|pri)$", f):
                    drops += 1
        if drops:
            score += min(5, 1.5 * drops); feats["drops"] = drops
        rare = sum(1 for m in members if self.rare_linux_bin(self.nodes.get(m) or {}))
        if rare:
            score += min(5, 2.0 * rare); feats["rare_bin"] = rare
        ext = [e for e in evs if e["kind"] == "ecar" and e["etype"] == "FLOW/CONNECT" and D.is_external_ip(e.get("dst_ip"))]
        if ext:
            strong = [e for e in ext if e.get("dst_ip") in self.cert_ip_ips]
            if strong:
                score += 6; feats["ext_cert"] = [e.get("dst_ip") for e in strong][:3]
            elif "cmd_ip" in feats or "jar_nontarget" in feats:
                score += 2; feats["ext_lit"] = [e.get("dst_ip") for e in ext][:3]
            else:
                score += 0.3
        kinds = {e["kind"] for e in evs}
        if "ecar" in kinds and "sysmon" in kinds:
            score += 0.5; feats["xsrc"] = 1
        if len(members) > 60:
            score -= 2
        return score, feats, members

    def choose(self):
        rows = []
        for key in self.nodes:
            s, f, members = self.score(key)
            if s > 0:
                rows.append((s, key, f, members))
        rows.sort(key=lambda x: -x[0])
        if not rows:
            return [], rows
        top_score, top_key = rows[0][0], rows[0][1]
        host_max = {}
        for s, key, f, members in rows:
            host_max[key[0]] = max(host_max.get(key[0], 0.0), s)
        hosts = {h for h, sc in host_max.items() if sc >= max(4.6, 0.6 * top_score)}
        chosen = []
        threshold = max(4.6, 0.45 * top_score)
        for s, key, f, members in rows:
            if key[0] not in hosts:
                continue
            strong = ("root_writable" in f or "ext_cert" in f or f.get("mod", 0) >= 3 or
                      (f.get("cmd", set()) & STRONG_CMD) or f.get("drops", 0) >= 2)
            if s >= threshold or (strong and s >= 3.0):
                chosen.append((s, key, f, members))
        # dedupe nested subtrees: keep a subtree only if no chosen ancestor covers it
        keys = [c[1] for c in chosen]
        final = []
        for s, key, f, members in chosen:
            covered = False
            k = key
            for _ in range(20):
                pp = self.parent.get(k)
                if pp is None:
                    break
                if pp in keys:
                    covered = True
                    break
                k = pp
            if not covered:
                final.append((s, key, f, members))
        return final, rows


def _pattern_blob(e, field):
    k = e["kind"]
    if field == "web":
        return e.get("raw") or (e.get("method_path") or "")
    if field == "dns":
        j = e.get("j") or {}
        return str(j.get("query") or "")
    if field == "conn":
        j = e.get("j") or {}
        if "id.resp_h" in j:
            return f"{j.get('id.orig_h')}->{j.get('id.resp_h')}:{j.get('id.resp_p')} {j.get('service','')}"
        return ""
    if field == "file":
        return (e.get("file") or "") + " " + ((e.get("j") or {}).get("target") or "")
    if field == "cmd":
        return e.get("cmd") or ""
    # raw: a compact textual view of the record
    if k == "web":
        return e.get("raw") or ""
    if k == "zeek":
        return json.dumps(e.get("j") or {}, ensure_ascii=False)
    return " ".join(str(e.get(x) or "") for x in ("host", "etype", "image", "cmd", "file", "dst_ip", "dst_port", "user"))


def analyze_events(events, model_rules=None):
    an = Analyzer(events, model_rules)
    chosen, rows = an.choose()
    if not chosen and rows:
        fallback = [r for r in rows[:10] if r[0] >= 3.0]
        chosen = fallback[:3]

    # derive tainted pids
    tainted: dict[str, set[int]] = defaultdict(set)
    c2_pids: dict[str, set[int]] = defaultdict(set)
    structural = {"bash", "sh", "dash", "zsh", "login", "systemd", "sshd", "sshd-session"}
    for s, key, f, members in chosen:
        host = key[0]
        root_img = D.basename((an.nodes.get(key) or {}).get("image") or "")
        linux_session = (an.nodes.get(key) or {}).get("image", "").startswith("/") and root_img in structural
        rare_roots = []
        for m in members:
            node = an.nodes.get(m) or {}
            if linux_session:
                if an.rare_linux_bin(node):
                    rare_roots.append(m)
                    tainted[host].add(m[1])
                    for c in an.subtree(m):
                        if c != m:
                            tainted[host].add(c[1])
            else:
                tainted[host].add(m[1])
        # ancestors between each rare binary and the session root are context
        for rr in rare_roots:
            k = rr
            for _ in range(20):
                if k == key:
                    tainted[host].add(k[1]); break
                tainted[host].add(k[1])
                pp = an.parent.get(k)
                if pp is None:
                    break
                k = pp
        # structural ancestors for session roots
        if linux_session:
            k = key
            for _ in range(10):
                pp = an.parent.get(k)
                if pp is None:
                    break
                pn = an.nodes.get(pp) or {}
                if D.basename(pn.get("image") or "").lower() in structural:
                    tainted[host].add(pp[1])
                k = pp
    # C2 pids: any tainted pid with external connect, or any process whose subtree scored ext_cert
    for s, key, f, members in chosen:
        if "ext_cert" in f or "ext_lit" in f:
            host = key[0]
            for m in members:
                for e in an.ev_key.get(m, ()):
                    if e["kind"] == "ecar" and e["etype"] == "FLOW/CONNECT" and D.is_external_ip(e.get("dst_ip")):
                        c2_pids[host].add(m[1]); tainted[host].add(m[1])

    # ---------------- evidence selection
    selected: set[str] = set()
    windows = {}
    for host, pids in tainted.items():
        for p in pids:
            create = (an.nodes.get((host, p)) or {}).get("ts", 0.0)
            term = 0.0
            for e in an.ev_key.get((host, p), ()):
                if e["kind"] == "ecar" and e["etype"] == "PROCESS/TERMINATE":
                    term = max(term, e["ts"])
            windows[(host, p)] = (create, term)
    for host, pids in tainted.items():
        for p in pids:
            start, term = windows[(host, p)]
            for e in an.ev_key.get((host, p), ()):
                et = e["etype"]
                if start and e["ts"]:
                    if e["ts"] < start - 30:
                        continue
                    if term:
                        if e["ts"] > term + 600:
                            continue
                    elif e["ts"] > start + 43200:
                        continue
                if e["kind"] == "ecar":
                    if et in ("PROCESS/CREATE", "PROCESS/TERMINATE"):
                        selected.add(e["id"])
                    elif et == "MODULE/LOAD":
                        fpath = (e.get("file") or "").lower()
                        in_burst = start == 0.0 or e["ts"] <= start + 1800
                        nonstd = bool(fpath) and "\\" in fpath and not (
                            D.WIN_SYSTEM.match(fpath) or D.WIN_PROGRAM.match(fpath))
                        same_dir = e.get("image") and "\\" in fpath and \
                            fpath.rsplit("\\", 1)[0] == e["image"].lower().rsplit("\\", 1)[0]
                        if in_burst or (nonstd and (D.basename(fpath) in D.WIN_MODULE_HIJACK or same_dir)):
                            selected.add(e["id"])
                    elif et.startswith("FILE/"):
                        fpath = (e.get("file") or "").lower()
                        sus = bool(re.search(r"\.(vbs|bat|cmd|ps1|js|dll|pri|exe)$", fpath)) or an.writable_strong(fpath)
                        if start == 0.0 or e["ts"] <= start + 1800 or sus:
                            selected.add(e["id"])
                    elif et == "FLOW/CONNECT":
                        if D.is_external_ip(e.get("dst_ip")):
                            selected.add(e["id"])
                    else:
                        selected.add(e["id"])
                else:
                    selected.add(e["id"])

    # login/session context
    anchors = {}
    for (host, pid), node in an.nodes.items():
        if host in tainted and pid in tainted[host] and node.get("user"):
            u = node["user"].split("\\")[-1].lower()
            anchors.setdefault((host, u), []).append(node.get("ts") or 0.0)
    service_users = {"system", "local service", "network service", "anonymous logon", "defaultaccount"}
    logins = defaultdict(list)
    for e in events:
        if e["kind"] == "ecar" and e["etype"] == "USER_SESSION/LOGIN":
            u = (e["user"] or "").split("\\")[-1].lower()
            logins[(host_base(e), u)].append(e)
    for (host, user), times in anchors.items():
        if user in service_users or user.endswith("$") or user.startswith(("dwm-", "umfd-")):
            continue
        first = min(times)
        cands = [e for e in logins.get((host, user), ())
                 if first - 7200 <= e["ts"] <= first + 60 and e.get("logon_type") not in ("5",)]
        if not cands:
            continue
        anchor_ev = max(cands, key=lambda x: x["ts"])
        selected.add(anchor_ev["id"])
        anchor = anchor_ev["ts"]
        for x in events:
            if abs(x["ts"] - anchor) > 15:
                continue
            if x["kind"] == "security" and x["etype"] == "security4624" and \
               (x["user"] or "").split("\\")[-1].lower() == user:
                selected.add(x["id"])
            elif x["kind"] == "syslog" and user in (x.get("msg") or "").lower() and \
                    re.search(r"session (opened|closed)|new session", x.get("msg") or "", re.I):
                selected.add(x["id"])

    # zeek correlation for C2 flows
    c2_flows = [e for e in events if e["id"] in selected and e["kind"] == "ecar" and
                e["etype"] == "FLOW/CONNECT" and D.is_external_ip(e.get("dst_ip"))]
    for fe in c2_flows:
        src, dst, port = fe.get("src_ip"), fe.get("dst_ip"), str(fe.get("dst_port"))
        uids = set()
        for z in events:
            if z["kind"] != "zeek":
                continue
            j = z.get("j") or {}
            if "id.orig_h" in j and j.get("id.orig_h") == src and j.get("id.resp_h") == dst and \
               str(j.get("id.resp_p")) == port and abs(z["ts"] - fe["ts"]) <= 15:
                selected.add(z["id"])
                if j.get("uid"):
                    uids.add(j["uid"])
        if uids:
            fuids = set()
            for z in events:
                if z["kind"] == "zeek" and (z.get("j") or {}).get("uid") in uids:
                    selected.add(z["id"])
            for z in events:
                if z["kind"] == "zeek":
                    j = z.get("j") or {}
                    cu = j.get("conn_uids") or []
                    if any(u in uids for u in cu):
                        selected.add(z["id"])
                        if j.get("fuid"):
                            fuids.add(j["fuid"])
            for z in events:
                if z["kind"] == "zeek":
                    j = z.get("j") or {}
                    if j.get("fuid") in fuids or (j.get("id") in fuids):
                        selected.add(z["id"])

    # ---------------- model-authored direct record patterns
    pattern_tactics = []
    rules_doc = getattr(an, "model_rules", None) or {}
    for item in (rules_doc.get("record_patterns") or [])[:20]:
        if not isinstance(item, dict):
            continue
        field = str(item.get("field") or "raw").lower()
        raw_re = str(item.get("regex") or "").strip()
        if not raw_re or len(raw_re) > 200:
            continue
        try:
            rx = re.compile(raw_re, re.I)
        except re.error:
            continue
        try:
            cap = int(item.get("max") or 40)
        except Exception:
            cap = 40
        cap = min(80, max(1, cap))
        matched = []
        for e in events:
            blob = _pattern_blob(e, field)
            if blob and rx.search(blob):
                matched.append(e)
                if len(matched) > cap:
                    break
        if len(matched) > cap or not matched:
            continue
        for e in matched:
            selected.add(e["id"])
        tactic = item.get("tactic")
        if isinstance(tactic, str) and TACTIC_RE.fullmatch(tactic):
            pattern_tactics.append((tactic, [e["id"] for e in matched][:3]))

    # ---------------- TA mapping
    by_id = {e["id"]: e for e in events}
    ta = {}
    # TA0002
    t2 = [(by_id[i]["ts"], i) for i in selected if by_id[i]["kind"] == "ecar"
          and by_id[i]["etype"] in ("PROCESS/CREATE", "USER_SESSION/LOGIN")]
    t2.sort()
    if not t2:
        t2 = [(by_id[i]["ts"], i) for i in selected if by_id[i]["kind"] == "sysmon" and by_id[i].get("evid") == 1]
    if t2:
        ta["TA0002"] = [i for _, i in t2[:3]]

    # TA0005
    t5 = []
    for i in selected:
        e = by_id[i]
        if e["kind"] == "sysmon" and e.get("evid") == 7:
            t5.append((0, e["ts"], i))
        elif e["kind"] == "ecar" and e["etype"] == "MODULE/LOAD" and e.get("file") and "\\" in e["file"]:
            f = e["file"].lower()
            if not (D.WIN_SYSTEM.match(f) or D.WIN_PROGRAM.match(f)):
                if D.basename(f) in an.hijack_names:
                    t5.append((0, e["ts"], i))
                else:
                    t5.append((1, e["ts"], i))
        elif e["kind"] == "ecar" and e["etype"] == "PROCESS/CREATE" and \
                re.search(r"(crash_?dump|dump|lsass|mimikatz|procdump|cred)", (e.get("image") or ""), re.I):
            t5.append((1, e["ts"], i))
    for i in selected:
        e = by_id[i]
        if e["kind"] == "ecar" and e["etype"] == "PROCESS/CREATE" and (e.get("image") or "").startswith("/"):
            img = (e.get("image") or "").lower()
            w = 0 if re.search(r"(crash_?dump|dump|lsass|mimikatz|procdump|cred)", img) else 2
            t5.append((w, e["ts"], i))
    t5.sort()
    if t5:
        out, seen = [], set()
        for _, _, i in t5:
            if i not in seen:
                seen.add(i); out.append(i)
            if len(out) >= 3:
                break
        ta["TA0005"] = out

    # TA0011
    if c2_flows:
        t11 = [(0, by_id[i]["ts"], i) for i in selected if by_id[i]["kind"] == "ecar"
               and by_id[i]["etype"] == "FLOW/CONNECT" and D.is_external_ip(by_id[i].get("dst_ip"))]
        for i in selected:
            if by_id[i]["kind"] in ("zeek",):
                t11.append((1, by_id[i]["ts"], i))
        t11.sort()
        out, seen = [], set()
        for _, _, i in t11:
            if i not in seen:
                seen.add(i); out.append(i)
            if len(out) >= 3:
                break
        if out:
            ta["TA0011"] = out

    for tactic, ids in pattern_tactics:
        if tactic not in ta and ids:
            ta[tactic] = ids
    hints = (an.model_rules or {}).get("tactic_hints") if hasattr(an, "model_rules") else None
    if isinstance(hints, dict) and selected:
        extra = 0
        for tactic, kws in hints.items():
            if extra >= 2:
                break
            if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic) or tactic in ta:
                continue
            if not isinstance(kws, list):
                kws = [kws]
            keys = [str(k).strip().lower() for k in kws if str(k).strip()]
            if not keys:
                continue
            hits = []
            for i in selected:
                e = by_id[i]
                blob = ((e.get("cmd") or "") + " " + (e.get("image") or "") +
                        " " + (e.get("file") or "")).lower()
                if any(k in blob for k in keys):
                    hits.append((e["ts"], i))
            if hits:
                hits.sort()
                ta[tactic] = [i for _, i in hits][:3]
                extra += 1

    # Conditional persistence / credential-access tactics
    t3 = []
    for i in selected:
        e = by_id[i]
        c = (e.get("cmd") or "").lower()
        f = (e.get("file") or "").lower()
        if (re.search(r"reg\s+add.*\\currentversion\\run", c) or
                re.search(r"schtasks.*/create|sc(\.exe)?\s+create|new-service", c) or
                re.search(r"\\(startup)\\|/etc/(cron|systemd)", f) or
                ("registry" in e["etype"].lower() and "run" in c)):
            t3.append((0, e["ts"], i))
    if t3:
        t3.sort()
        ta["TA0003"] = [i for _, _, i in t3[:3]]
    t6 = []
    for i in selected:
        e = by_id[i]
        c = (e.get("cmd") or "").lower() + " " + (e.get("image") or "").lower()
        f = (e.get("file") or "").lower()
        if re.search(r"(lsass|mimikatz|procdump|secretsdump|ntds\.dit|sam\b.*security|credential|sekurlsa)", c) or \
                re.search(r"\\(config\\(sam|security|system)|ntds\.dit)|/etc/(shadow|gshadow)", f):
            t6.append((0, e["ts"], i))
    if t6:
        t6.sort()
        ta["TA0006"] = [i for _, _, i in t6[:3]]

    pred = {"ta_physical_ids": ta, "physical_id_set": sorted(selected)}
    return pred, an, chosen, tainted, rows


def analyze_scene(index_path: Path, data_dir: Path, model_rules=None):
    events = D.load_scene(index_path, data_dir)
    return analyze_events(events, model_rules)


# ----------------------------------------------------------------------------
# broad candidate pool (high recall) for agent triage
# ----------------------------------------------------------------------------

_CAND_WRITABLE = re.compile(
    r"\\users\\[^\\]+\\(downloads|desktop|public|appdata\\local\\temp)\\|"
    r"\\(templates|startup|programdata)\\|^/(tmp|home|opt|var/tmp|dev/shm)/", re.I)


def _cand_writable(path):
    return bool(path and _CAND_WRITABLE.search(path))


def build_candidates(events, limit=180):
    """Rank a broad, high-recall candidate pool for the agent to triage."""
    scored = {}

    def add(e, pts, reason):
        cur = scored.get(e["id"])
        if cur is None:
            scored[e["id"]] = [pts, {reason}, e]
        else:
            cur[0] += pts
            cur[1].add(reason)

    for e in events:
        k = e["kind"]
        if k == "ecar":
            et = e["etype"]
            img = (e.get("image") or "")
            cmd = (e.get("cmd") or "")
            f = (e.get("file") or "")
            if et == "PROCESS/CREATE":
                if _cand_writable(img):
                    add(e, 12, "writable_image")
                if re.search(r"copy\s+/?y?\b.*\\windows\\(system32|adfs|systemresources)\\", cmd, re.I):
                    add(e, 12, "copy_to_system")
                if re.search(r"\.(vbs|bat|cmd|ps1|js)\b", cmd, re.I):
                    add(e, 8, "script_cmd")
                if img.startswith(("/tmp", "/home", "/usr/local", "/dev/shm")):
                    add(e, 8, "nonstandard_path")
            elif et == "FILE/CREATE":
                if _cand_writable(f) and re.search(r"\.(exe|dll|vbs|bat|cmd|ps1|js|pri|scr)$", f, re.I):
                    add(e, 10, "payload_drop")
            elif et == "MODULE/LOAD":
                if f and "\\" in f and not re.match(r"^c:\\windows\\(system32|syswow64|winsxs|microsoft\.net)\\", f, re.I) \
                        and not re.match(r"^c:\\program files", f, re.I):
                    add(e, 8, "nonstd_module")
            elif et == "FLOW/CONNECT" and is_external_ip(e.get("dst_ip")):
                add(e, 6, "external_conn")
            elif et == "USER_SESSION/LOGIN":
                add(e, 2, "login")
        elif k == "sysmon":
            if e.get("evid") in (1, 7, 11):
                add(e, 4, "sysmon")
            elif e.get("evid") == 10 and "lsass" in (e.get("target") or "").lower():
                add(e, 12, "lsass_access")
        elif k == "security":
            if e.get("evid") in (4688, 4689):
                add(e, 3, "security")
        elif k == "web":
            raw = e.get("raw") or ""
            if re.search(r"(union\s+select|\.\./|%2e%2e|cmd=|shell|base64|<script|phpinfo)", raw, re.I):
                add(e, 14, "web_attack")
        elif k == "zeek":
            j = e.get("j") or {}
            q = str(j.get("query") or "")
            if q and (len(q) > 40 or q.count(".") >= 5):
                add(e, 10, "dns_tunnel")
            elif "id.resp_h" in j and is_external_ip(j.get("id.resp_h")):
                add(e, 4, "net_conn")
    ranked = sorted(scored.items(), key=lambda kv: (-kv[1][0], kv[1][2].get("ts") or 0))
    quota = max(20, int(limit * 0.3))
    chosen = []
    seen_ids = set()
    for pid, (pts, reasons, e) in ranked[:max(0, limit - quota)]:
        chosen.append({"id": pid, "score": pts, "reasons": sorted(reasons), "line": _event_line(e)})
        seen_ids.add(pid)
    # long-tail diversity quota: events that matched NO signal, round-robin by host,
    # so unfamiliar attack shapes can still enter the pool
    buckets = {}
    seen_sig = set()
    for e in events:
        if e["id"] in scored or e["id"] in seen_ids:
            continue
        k = e["kind"]
        et = e.get("etype", "")
        host = (e.get("host") or "").split(".")[0]
        if k == "ecar" and et in ("PROCESS/CREATE", "FILE/CREATE", "FLOW/CONNECT"):
            sig = (host, et, D.basename(e.get("image") or e.get("file") or e.get("dst_ip") or ""))
        elif k == "web":
            sig = (host, "web", (e.get("method_path") or "")[:24])
        elif k == "zeek":
            j = e.get("j") or {}
            sig = (host, "zeek", str(j.get("id.resp_p") or j.get("query") or "")[:24])
        elif k == "syslog":
            sig = (host, "syslog", str(e.get("prog") or ""))
        else:
            continue
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        buckets.setdefault(host or "-", []).append(e)
    hosts = list(buckets)
    while len(chosen) < limit and hosts:
        progressed = False
        for h in list(hosts):
            if buckets[h]:
                e = buckets[h].pop(0)
                chosen.append({"id": e["id"], "score": 0.5, "reasons": ["diverse_sample"],
                               "line": _event_line(e)})
                seen_ids.add(e["id"])
                progressed = True
                if len(chosen) >= limit:
                    break
            else:
                hosts.remove(h)
        if not progressed:
            break
    return chosen


# ----------------------------------------------------------------------------
# cross-scene rule bank matching (deterministic, no model cost)
# ----------------------------------------------------------------------------

def cross_match(events, bank, exclude=None, cap=50):
    """Apply other scenes' (sanitized) rules to this scene; return candidates."""
    compiled = []
    for src, rules in (bank or {}).items():
        if src == exclude or not isinstance(rules, dict):
            continue
        for key, field in (("suspicious_image_patterns", "img"),
                           ("suspicious_cmd_patterns", "cmd")):
            vals = rules.get(key)
            if isinstance(vals, list):
                for p in vals[:15]:
                    try:
                        compiled.append((re.compile(str(p), re.I), field, src))
                    except re.error:
                        pass
        for rp in (rules.get("record_patterns") or [])[:10]:
            if isinstance(rp, dict):
                rx = str(rp.get("regex") or "")
                field = str(rp.get("field") or "raw").lower()
                if rx:
                    try:
                        compiled.append((re.compile(rx, re.I), field, src))
                    except re.error:
                        pass
    hits, seen = [], set()
    for e in events:
        for rx, field, src in compiled:
            if field == "img":
                blob = e.get("image") or ""
            elif field == "cmd":
                blob = e.get("cmd") or ""
            else:
                blob = _pattern_blob(e, field)
            if blob and rx.search(blob):
                if e["id"] not in seen:
                    seen.add(e["id"])
                    hits.append((e, src))
                break
        if len(hits) >= cap:
            break
    return [{"id": e["id"], "score": 5, "reasons": ["cross_scene:" + src], "line": _event_line(e)}
            for e, src in hits]

# ============================================================================
# optional LLM refinement (additive only; never required for correctness)
# ============================================================================

TACTIC_RE = re.compile(r"^TA\d{4}$")


def _event_line(e):
    k = e["kind"]
    if k == "ecar":
        parts = [e["etype"], f"host={host_base(e)}"]
        if e.get("pid") is not None:
            parts.append(f"pid={e.get('pid')}")
        if e.get("user"):
            parts.append(f"user={e.get('user')}")
        if e.get("image"):
            parts.append(f"img={e.get('image')[-90:]}")
        if e.get("cmd"):
            parts.append(f"cmd={e.get('cmd')[:110]}")
        if e.get("file"):
            parts.append(f"file={e.get('file')[-90:]}")
        if e.get("dst_ip"):
            parts.append(f"dst={e.get('dst_ip')}:{e.get('dst_port')}")
        return f"{e['id']} | " + " ".join(parts)
    if k == "sysmon":
        return (f"{e['id']} | sysmon{e.get('evid')} host={host_base(e)} "
                f"img={(e.get('image') or '')[-70:]} cmd={(e.get('cmd') or '')[:80]} "
                f"file={(e.get('file') or '')[-70:]} dst={e.get('dst_ip')}:{e.get('dst_port')}")
    if k == "security":
        return (f"{e['id']} | security{e.get('evid')} host={host_base(e)} "
                f"user={e.get('user')} img={(e.get('image') or '')[-70:]} cmd={(e.get('cmd') or '')[:80]}")
    if k == "syslog":
        return f"{e['id']} | syslog host={e.get('host')} {str(e.get('msg'))[:140]}"
    if k == "zeek":
        j = e.get("j") or {}
        return (f"{e['id']} | zeek uid={j.get('uid')} {j.get('id.orig_h')}->{j.get('id.resp_h')}:{j.get('id.resp_p')} "
                f"subj={str(j.get('certificate.subject'))[:60]} q={j.get('query')} uri={j.get('uri')}")
    return f"{e['id']} | {k} {str(e.get('cmd'))[:120]}"


def _evidence_digest(an, by_id, ids, limit=90):
    priority = []
    rest = []
    for i in ids:
        e = by_id.get(i)
        if not e:
            continue
        if e["kind"] == "ecar" and e["etype"] in ("PROCESS/CREATE", "PROCESS/TERMINATE", "FILE/CREATE",
                                                  "MODULE/LOAD", "FLOW/CONNECT"):
            priority.append(e)
        elif e["kind"] == "sysmon" and e.get("evid") in (1, 5, 7, 11):
            priority.append(e)
        elif e["kind"] == "security" and e.get("evid") in (4624, 4688, 4689):
            priority.append(e)
        else:
            rest.append(e)
    seen, lines = set(), []
    for e in priority + rest:
        if e["id"] in seen:
            continue
        seen.add(e["id"])
        lines.append(_event_line(e))
        if len(lines) >= limit:
            break
    return "\n".join(lines)


TA_SYSTEM = (
    "你是资深安全运营分析师。你只能使用用户提供的候选物理记录ID，严禁编造或改写ID。"
    "任务：判断这些记录属于哪些 MITRE ATT&CK 战术阶段（TA编号，例如 TA0001/TA0002/TA0005/TA0006/TA0011）。"
    "只输出严格 JSON，不要解释，不要 markdown。格式：{\"ta_physical_ids\": {\"TAxxxx\": [\"pr-...\"]}}。"
    "每个战术最多 3 个证据ID；没有把握的战术不要输出；不输出 TA0002/TA0005/TA0011 之外你已经看到的同义内容也可以。"
)


def augment_with_llm(pred, an, rows, client, max_extra_ta=2, max_prompt_chars=13000):
    """Refine prediction with an optional LLM. Additive-only:

    - when rules selected evidence: only additional ATT&CK tactics whose IDs
      are already in physical_id_set are accepted (at most ``max_extra_ta``);
    - when rules selected nothing: the model may pick IDs from a bounded
      digest of candidate subtrees (empty prediction would score 0 anyway).
    Any failure returns the rule prediction unchanged.
    """
    if client is None or not client.available():
        return pred
    by_id = {e["id"]: e for e in an.events}
    selected = list(pred.get("physical_id_set") or [])
    if selected:
        digest = _evidence_digest(an, by_id, selected)
        user = ("以下是一次事件中由检测规则筛出的候选攻击证据记录（每行：ID | 类型 | 细节）。\n"
                "已确定的战术：" + ",".join(sorted(pred.get("ta_physical_ids") or {})) + "\n"
                "请只补充你认为确有把握、但尚未列出的战术及其证据ID（ID必须出现在下面）：\n"
                + digest)
        resp = client.chat_json(TA_SYSTEM, user, max_tokens=900)
        if not isinstance(resp, dict):
            return pred
        ta_map = resp.get("ta_physical_ids")
        if not isinstance(ta_map, dict):
            return pred
        selected_set = set(selected)
        added = 0
        for tactic, raw in ta_map.items():
            if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
                continue
            if tactic in pred["ta_physical_ids"]:
                continue
            values = raw if isinstance(raw, list) else [raw]
            clean = [v for v in values if isinstance(v, str) and v in selected_set and v in by_id]
            if not clean:
                continue
            pred["ta_physical_ids"][tactic] = clean[:3]
            added += 1
            if added >= max_extra_ta:
                break
        return pred

    # rules found nothing: bounded candidate digest from top-scored subtrees
    cand_ids, lines = set(), []
    used = 0
    for s, key, f, members in rows[:12]:
        node = an.nodes.get(key) or {}
        lines.append(f"## 候选子树 host={key[0]} pid={key[1]} img={(node.get('image') or '')[-80:]} "
                     f"cmd={(node.get('cmd') or '')[:80]} score={round(s, 1)}")
        n = 0
        for m in members:
            for e in an.ev_key.get(m, ()):
                if e["id"] in cand_ids:
                    continue
                cand_ids.add(e["id"])
                lines.append(_event_line(e))
                n += 1
                used += len(_event_line(e))
                if n >= 6 or used > max_prompt_chars:
                    break
            if n >= 6 or used > max_prompt_chars:
                break
        if used > max_prompt_chars:
            break
    if not cand_ids:
        return pred
    user = ("以下是从一个场景中抽取的可疑进程子树候选（含代表记录ID）。请判断哪些记录属于攻击链，"
            "并给出战术阶段。只输出严格JSON："
            "{\"physical_id_set\": [\"pr-...\"], \"ta_physical_ids\": {\"TAxxxx\": [\"pr-...\"]}}；"
            "ID必须来自下面候选；不确定就不要输出。\n" + "\n".join(lines))
    resp = client.chat_json(TA_SYSTEM, user, max_tokens=1500)
    if not isinstance(resp, dict):
        return pred
    raw_ids = resp.get("physical_id_set")
    if not isinstance(raw_ids, list):
        return pred
    chosen = [x for x in raw_ids if isinstance(x, str) and x in cand_ids][:120]
    if not chosen:
        return pred
    ta_map = {}
    chosen_set = set(chosen)
    raw_ta = resp.get("ta_physical_ids")
    if isinstance(raw_ta, dict):
        for tactic, raw in raw_ta.items():
            if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
                continue
            values = raw if isinstance(raw, list) else [raw]
            clean = [v for v in values if isinstance(v, str) and v in chosen_set]
            if clean:
                ta_map[tactic] = clean[:3]
    if "TA0002" not in ta_map:
        pcs = sorted((by_id[i]["ts"], i) for i in chosen
                     if by_id[i]["kind"] == "ecar" and by_id[i]["etype"] in ("PROCESS/CREATE", "USER_SESSION/LOGIN"))
        if pcs:
            ta_map["TA0002"] = [i for _, i in pcs[:3]]
    return {"ta_physical_ids": ta_map, "physical_id_set": sorted(chosen_set)}


# ----------------------------------------------------------------------------
# LLM-authored rule induction (samples -> JSON ruleset -> deterministic scan)
# ----------------------------------------------------------------------------

RULE_SYSTEM = (
    "你是资深检测工程师。输入是单个企业日志场景的一小段样本（含真实攻击链与大量正常噪声），"
    "你要写出能在几十万条日志上执行、且能区分攻击与正常运维的检测规则。"
    "只输出严格JSON，不要解释，不要markdown，不要输出任何记录ID。\n"
    "样本每行：记录ID | 来源 字段=值...；SUBTREE 行是规则引擎当前认为可疑的进程子树，仅供参考，可能是误报。\n"
    "分析步骤：\n"
    "1) 沿进程创建链找故事线：用户可写/非标准目录的可执行体（Users\\*\\Downloads|Desktop|Public、"
    "AppData\\Local\\Temp、ProgramData 非安装器、/tmp、/home、/usr/local/bin 非白名单）；"
    "shell/系统进程拉起 cmd/powershell/wscript/mshta；copy /y 到系统目录（Windows\\System32|ADFS|SystemResources）；"
    "脚本载荷落地（.vbs/.bat/.cmd/.ps1/.js/.dll/.pri，尤其 Templates/Startup/ProgramData）；"
    "加载非系统目录 DLL（同目录或可写目录，尤其 version.dll/winmm.dll/dbghelp.dll 等易劫持名）；"
    "外联裸 IP、证书 CN=<IP>、非常见端口；Linux shell 子进程执行本场仅出现 1-2 次且非白名单的二进制、"
    "show configuration、jar --target 非域名。\n"
    "2) 必须写正常噪声规则：安装器/补丁（setup|installer|update|kb\\d+）、办公软件目录"
    "（AppData\\Local\\<厂商>、Program Files、Chrome/Zoom/Slack/Teams/OneDrive/GoogleDriveFS）、"
    "运维脚本（powershell -EncodedCommand、-Exec Bypass -File compliance/deploy/backup）、"
    "开发噪声（go-build-cache、.cache、cargo/npm/gcc/git）、系统服务（svchost 常规子进程、systemd --user、"
    "sshd、packagekit、apt、fstrim、ua_timer、motd-news）、云元数据 169.254.169.254。这些是设计好的干扰项。\n"
    "3) 规则要求：Python 正则（re.I），长度<=160，禁止嵌套 .* 灾难正则；可疑镜像/命令行规则应在样本进程创建中"
    "至少命中1次且不超过约2%（命中0次或过宽都会被规则引擎丢弃）；benign 规则必须能命中样本中的正常记录；"
    "不要只写 cmd.exe/powershell.exe/bash 这类泛化词。\n"
    "输出 schema：{\"suspicious_image_patterns\":[],\"suspicious_cmd_patterns\":[],"
    "\"benign_noise_patterns\":[],\"hijack_module_names\":[],\"rare_binary_max_count\":2,"
    "\"tactic_hints\":{\"TA0005\":[\"keyword\"]},"
    "\"record_patterns\":[{\"field\":\"web|dns|conn|file|cmd|raw\",\"regex\":\"...\",\"max\":40,\"tactic\":\"TA00xx\"}]}。"
    "当攻击没有明显进程树（Web 利用、DNS 隧道、纯网络 C2）或需要精确锁定某类记录时，用 record_patterns 直接匹配记录："
    "field 指定匹配对象（web 请求行、dns 查询名、conn 五元组、文件路径、命令行或原始记录），regex 必须具体（命中不超过约2%），"
    "max 为最多命中条数（默认40），tactic 可给出该模式对应的战术。"
    "tactic_hints 只在样本确实出现对应行为时写；TA0001 初始访问/TA0002 执行/TA0003 持久化/"
    "TA0005 防御规避/TA0006 凭据访问/TA0011 命令控制。"
)


def _rule_sample(an, rows, max_lines=130, max_chars=9000):
    lines, used = [], {"n": 0}

    def add(text):
        if len(lines) >= max_lines or used["n"] + len(text) + 1 > max_chars:
            return False
        lines.append(text)
        used["n"] += len(text) + 1
        return True

    for score, key, f, members in rows[:12]:
        node = an.nodes.get(key) or {}
        add(f"SUBTREE score={round(score, 1)} host={key[0]} pid={key[1]} "
            f"img={(node.get('image') or '')[-90:]} cmd={(node.get('cmd') or '')[:100]}")
        n = 0
        for m in members:
            for e in an.ev_key.get(m, ()):
                useful = ((e["kind"] == "ecar" and e["etype"] in
                           ("PROCESS/CREATE", "FILE/CREATE", "MODULE/LOAD", "FLOW/CONNECT")) or
                          (e["kind"] == "sysmon" and e.get("evid") in (1, 3, 7, 11)) or
                          (e["kind"] == "security" and e.get("evid") in (4624, 4688, 4689)))
                if useful:
                    add(_event_line(e))
                    n += 1
                    if n >= 4:
                        break
            if n >= 4:
                break
    top_hosts = {k[0] for _, k, _, _ in rows[:3]}
    benign = 0
    for e in an.events:
        if benign >= 45:
            break
        if e["kind"] == "ecar" and e["etype"] == "PROCESS/CREATE" and e.get("image") \
                and host_base(e) not in top_hosts:
            if add(_event_line(e)):
                benign += 1
    # raw anomaly samples independent of the built-in scoring, so the agent
    # can spot attack shapes the rules missed (web, dns, rare binaries, drops)
    img_counts = {}
    for e in an.events:
        if e["kind"] == "ecar" and e["etype"] == "PROCESS/CREATE" and e.get("image"):
            img_counts[e["image"]] = img_counts.get(e["image"], 0) + 1
    ext_peers, drops, rare, web_lines, dns_lines, logins = {}, [], [], [], [], []
    import re as _re
    for e in an.events:
        if e["kind"] == "ecar" and e["etype"] == "FLOW/CONNECT" and D.is_external_ip(e.get("dst_ip")):
            key = f"{e.get('dst_ip')}:{e.get('dst_port')}"
            ext_peers[key] = ext_peers.get(key, 0) + 1
        if e["kind"] == "ecar" and e["etype"] == "FILE/CREATE" and e.get("file"):
            f = e["file"].lower()
            if _re.search(r"\\(downloads|desktop|public|templates|startup|programdata)\\|/(tmp|home|opt)/", f) \
                    and _re.search(r"\.(exe|dll|vbs|bat|cmd|ps1|js|pri|elf|sh|py)$", f):
                if len(drops) < 15:
                    drops.append(e)
        if e["kind"] == "ecar" and e["etype"] == "PROCESS/CREATE" and e.get("image") \
                and img_counts.get(e["image"], 0) <= 2 and e.get("image").startswith("/"):
            if len(rare) < 15:
                rare.append(e)
        if e["kind"] == "web":
            raw = (e.get("raw") or "")
            if len(web_lines) < 12 and _re.search(r"(union\s+select|\.\./|%2e%2e|cmd=|shell|powershell|base64|<script)", raw, _re.I):
                web_lines.append(e)
            elif len(web_lines) < 6 and e.get("status") in ("200", "302"):
                web_lines.append(e)
        if e["kind"] == "zeek":
            j = e.get("j") or {}
            q = str(j.get("query") or "")
            if q and (len(q) > 40 or q.count(".") >= 5) and len(dns_lines) < 12:
                dns_lines.append(e)
        if e["kind"] == "ecar" and e["etype"] == "USER_SESSION/LOGIN" and len(logins) < 8:
            logins.append(e)
    lines.append("## RAW ANOMALY SAMPLES (independent of built-in scoring)")
    add("EXTERNAL_PEERS(top): " + ", ".join(f"{k}x{v}" for k, v in
        sorted(ext_peers.items(), key=lambda kv: -kv[1])[:12]))
    for e in drops:
        add("DROP " + _event_line(e))
    for e in rare:
        add("RARE " + _event_line(e))
    for e in web_lines:
        add("WEB " + _event_line(e))
    for e in dns_lines:
        add("DNS " + _event_line(e))
    for e in logins:
        add("LOGIN " + _event_line(e))
    return "\n".join(lines)


def _validate_model_rules(resp, an):
    if not isinstance(resp, dict):
        return None
    nodes = an.nodes
    n = max(1, len(nodes))

    def compile_list(key, cap=15, maxlen=160, max_hits_ratio=0.03, min_hits=1):
        out = []
        raw = resp.get(key)
        if not isinstance(raw, list):
            return out
        for value in raw[:cap]:
            if not isinstance(value, str):
                continue
            value = value.strip()
            if not value or len(value) > maxlen:
                continue
            if re.search(r"\([^)]*[+*][^)]*\)[+*{]", value):
                continue
            try:
                rx = re.compile(value, re.I)
            except re.error:
                continue
            hits = 0
            for node in nodes.values():
                blob = (node.get("image") or "") + " " + (node.get("cmd") or "")
                if blob.strip() and rx.search(blob):
                    hits += 1
            if min_hits <= hits <= max(5, int(max_hits_ratio * n)):
                out.append(value)
        return out

    keep_img = compile_list("suspicious_image_patterns", max_hits_ratio=0.02)
    keep_cmd = compile_list("suspicious_cmd_patterns", max_hits_ratio=0.03)
    keep_benign = []
    raw_benign = resp.get("benign_noise_patterns")
    if isinstance(raw_benign, list):
        for value in raw_benign[:15]:
            if not isinstance(value, str):
                continue
            value = value.strip()
            if not value or len(value) > 160:
                continue
            try:
                re.compile(value, re.I)
            except re.error:
                continue
            keep_benign.append(value)
    hijack = []
    raw_hijack = resp.get("hijack_module_names")
    if isinstance(raw_hijack, list):
        for value in raw_hijack[:15]:
            if isinstance(value, str):
                base = D.basename(value.strip()).lower()
                if base.endswith(".dll") and 3 <= len(base) <= 40:
                    hijack.append(base)
    try:
        rare = int(resp.get("rare_binary_max_count", 2))
    except Exception:
        rare = 2
    rare = min(5, max(1, rare))
    hints = {}
    raw_hints = resp.get("tactic_hints")
    if isinstance(raw_hints, dict):
        for tactic, kws in list(raw_hints.items())[:10]:
            if isinstance(tactic, str) and TACTIC_RE.fullmatch(tactic):
                if not isinstance(kws, list):
                    kws = [kws]
                keys = [str(k).strip().lower() for k in kws[:8] if str(k).strip()]
                if keys:
                    hints[tactic] = keys
    rules = {
        "suspicious_image_patterns": keep_img,
        "suspicious_cmd_patterns": keep_cmd,
        "benign_noise_patterns": keep_benign,
        "hijack_module_names": hijack,
        "rare_binary_max_count": rare,
        "tactic_hints": hints,
    }
    if not any((keep_img, keep_cmd, keep_benign, hijack, hints)):
        return None
    return rules


def llm_generate_rules(an, rows, client, max_tokens=None):
    """Ask the model to induce a detection ruleset from a bounded sample."""
    if client is None or not client.available():
        return None
    if max_tokens is None:
        model = (getattr(client, "model", "") or "").lower()
        max_tokens = 8000 if model.startswith("glm") else 4000
    sample = _rule_sample(an, rows)
    if not sample:
        return None
    user = ("以下是同一场景的日志样本（含可疑子树与正常噪声）。请归纳检测规则：\n"
            + sample)
    resp = client.chat_json(RULE_SYSTEM, user, max_tokens=max_tokens)
    return _validate_model_rules(resp, an) if isinstance(resp, dict) else None


# ----------------------------------------------------------------------------
# LLM review pass: remove likely false positives from the final evidence set
# ----------------------------------------------------------------------------

REVIEW_SYSTEM = (
    "你是资深安全分析师，负责复核一次事件检测结果，目标是降低误报。"
    "下面每行是规则引擎选出的候选攻击证据（ID | 类型 | 主机 | 细节）。"
    "请找出其中其实是正常办公/运维活动、不应计入攻击证据的记录。"
    "只输出严格JSON：{\"drop\":[\"pr-...\"]}；ID必须来自下面列表；"
    "没有把握就保留（输出 {\"drop\":[]}），误删真实攻击证据代价很高。不要解释，不要markdown。"
)


def _protected_for_review(e):
    """Structural evidence that must never be dropped by the reviewer."""
    if e["kind"] == "ecar" and e["etype"] in ("PROCESS/CREATE", "PROCESS/TERMINATE"):
        return True
    if e["kind"] == "ecar" and e["etype"] == "FILE/CREATE" and (
            re.search(r"\.(exe|dll|vbs|bat|cmd|ps1|js|scr|pri)$", (e.get("file") or ""), re.I)):
        return True
    if e["kind"] == "ecar" and e["etype"] == "FLOW/CONNECT" and D.is_external_ip(e.get("dst_ip")):
        return True
    if e["kind"] == "sysmon" and e.get("evid") == 7:
        return True
    return False


def llm_review_selection(pred, an, client, min_ids=40, max_drop_ratio=0.30, max_prompt_chars=12000):
    """Ask the model to drop likely-benign records (precision guard).

    Safety: protected structural evidence is never dropped; at most
    ``max_drop_ratio`` of the set is removed; a review that would leave less
    than 60% of the records is rejected as over-aggressive.
    """
    if client is None or not client.available():
        return pred
    selected = list(pred.get("physical_id_set") or [])
    if len(selected) < min_ids:
        return pred
    by_id = {e["id"]: e for e in an.events}
    lines, used = [], 0
    for i in selected:
        e = by_id.get(i)
        if not e:
            continue
        line = _event_line(e)
        if used + len(line) > max_prompt_chars:
            break
        lines.append(line)
        used += len(line) + 1
    if not lines:
        return pred
    user = "候选攻击证据（每行：ID | 类型 | 细节）：\n" + "\n".join(lines)
    resp = client.chat_json(REVIEW_SYSTEM, user, max_tokens=4000)
    if not isinstance(resp, dict):
        return pred
    raw = resp.get("drop")
    if not isinstance(raw, list):
        return pred
    selected_set = set(selected)
    protect = {i for i in selected if _protected_for_review(by_id[i])}
    drops = []
    seen = set()
    for i in raw:
        if not isinstance(i, str) or i not in selected_set or i in seen or i in protect:
            continue
        seen.add(i)
        drops.append(i)
    cap = int(len(selected) * max_drop_ratio)
    drops = drops[:max(1, cap)] if drops else []
    if not drops:
        return pred
    keep = [i for i in selected if i not in set(drops)]
    if len(keep) < 0.6 * len(selected):
        return pred
    ta = {}
    keep_set = set(keep)
    for tactic, ids in (pred.get("ta_physical_ids") or {}).items():
        values = ids if isinstance(ids, list) else [ids]
        kept = [v for v in values if v in keep_set]
        if kept:
            ta[tactic] = kept
    return {"ta_physical_ids": ta, "physical_id_set": keep}


# ----------------------------------------------------------------------------
# Self-refinement loop: score the rule outcome without labels, revise rules
# ----------------------------------------------------------------------------

REVISE_SYSTEM = (
    "你是资深检测工程师，正在迭代检测规则。你会看到：上一版规则(JSON)、它在本场景上的"
    "检测结果摘要（数量/类型/主机分布/命中的正常模式样例）以及质量评估。"
    "请修改规则，让攻击证据更准确、更完整：结果太多就收紧可疑模式并补充正常噪声模式；"
    "结果太少/为空就放宽可疑模式或补充新的可疑特征。"
    "只输出完整的规则JSON（与之前相同 schema），不要解释，不要markdown，不要输出ID。"
)


def _rule_benign_ratio(an, rules, ids, by_id):
    pats = []
    for p in (rules.get("benign_noise_patterns") or []):
        try:
            pats.append(re.compile(str(p), re.I))
        except re.error:
            pass
    if not pats:
        return 0.0
    hits = total = 0
    for i in ids:
        e = by_id.get(i)
        if not e:
            continue
        blob = ((e.get("cmd") or "") + " " + (e.get("image") or "") +
                " " + (e.get("file") or "")).strip()
        if not blob:
            continue
        total += 1
        if any(p.search(blob) for p in pats):
            hits += 1
    return hits / max(1, total)


def result_quality(pred, an, rules, rows):
    """Label-free quality proxy used only to compare iterations."""
    ids = list(pred.get("physical_id_set") or [])
    n = len(ids)
    if n == 0:
        return 0.0
    by_id = {e["id"]: e for e in an.events}
    top = rows[0][0] if rows else 0.0
    benign = _rule_benign_ratio(an, rules or {}, ids, by_id)
    protected = sum(1 for i in ids if i in by_id and _protected_for_review(by_id[i]))
    classes = set()
    hosts = set()
    for i in ids:
        e = by_id.get(i)
        if not e:
            continue
        classes.add((e["kind"], e["etype"]))
        if e.get("host"):
            hosts.add(e["host"].split(".")[0].lower())
    q = 0.0
    q += 20.0 if 8 <= n <= 60 else (10.0 if n <= 100 else -15.0)
    q += min(20.0, top)
    q += min(10.0, 1.5 * len(classes))
    q += 15.0 * (1.0 - min(1.0, 2.0 * benign))
    q += 10.0 * min(1.0, 2.0 * protected / max(1, n))
    if len(hosts) > 3:
        q -= 5.0
    return q


def _result_summary(pred, an, rules, limit=40):
    by_id = {e["id"]: e for e in an.events}
    ids = list(pred.get("physical_id_set") or [])
    counts = Counter()
    hosts = Counter()
    benign_examples = []
    pats = []
    for p in (rules.get("benign_noise_patterns") or []):
        try:
            pats.append(re.compile(str(p), re.I))
        except re.error:
            pass
    for i in ids:
        e = by_id.get(i)
        if not e:
            continue
        counts[e["etype"] if e["kind"] == "ecar" else e["kind"]] += 1
        if e.get("host"):
            hosts[e["host"].split(".")[0]] += 1
        blob = ((e.get("cmd") or "") + " " + (e.get("image") or "") + " " + (e.get("file") or ""))
        if pats and blob.strip() and any(p.search(blob) for p in pats) and len(benign_examples) < 8:
            benign_examples.append(_event_line(e))
    lines = [f"选中记录数={len(ids)}",
             "类型分布=" + str(dict(counts.most_common(10))),
             "主机分布=" + str(dict(hosts.most_common(5))),
             f"匹配正常模式的比例≈{_rule_benign_ratio(an, rules, ids, by_id):.2f}"]
    if benign_examples:
        lines.append("疑似正常的记录样例：")
        lines.extend(benign_examples)
    if rows:
        lines.append(f"最高子树分={rows[0][0]:.1f}")
    return "\n".join(lines)


def llm_revise_rules(an, rows, client, prev_rules, prev_pred, feedback, max_tokens=None):
    """Ask the model to revise the ruleset after seeing its own outcome."""
    if client is None or not client.available():
        return None
    if max_tokens is None:
        model = (getattr(client, "model", "") or "").lower()
        max_tokens = 8000 if model.startswith("glm") else 4000
    summary = _result_summary(prev_pred, an, prev_rules)
    user = ("上一版规则：\n" + json.dumps(prev_rules, ensure_ascii=False) +
            "\n\n它在当前场景的检测结果：\n" + summary +
            "\n\n质量评估：" + (feedback or "") +
            "\n\n请输出修订后的完整规则JSON。")
    resp = client.chat_json(REVISE_SYSTEM, user, max_tokens=max_tokens)
    return _validate_model_rules(resp, an) if isinstance(resp, dict) else None

