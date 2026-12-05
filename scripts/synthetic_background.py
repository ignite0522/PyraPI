"""Native, reproducible enterprise workload telemetry for offline regression.

This module does not open the official training set, copy captured records, or
execute command lines.  Commands below are inert strings passed to the same
telemetry renderer used for the labelled challenge activities.  A workload is
kept intact when the requested physical-record budget is reached.
"""
from __future__ import annotations

import hashlib
import random
from bisect import bisect_left, insort
from collections import Counter, defaultdict
from datetime import datetime, timezone


DEVELOPMENT_TEMPLATES = (
    "desktop_document_export", "package_rollout", "remote_diagnostics",
    "directory_inventory", "scheduled_database_backup", "web_order_export",
    "release_webhook", "interactive_linux_maintenance",
)
HOLDOUT_TEMPLATES = (
    "windows_build_and_sign", "device_enrollment", "research_etl",
    "replica_recovery", "media_transcoding", "incident_collection",
)

PROFILES = (
    ("regional_accounting", "ledger", (5, 4, 2, 2, 3, 2, 1, 3)),
    ("distribution_operations", "dispatch", (2, 5, 3, 1, 3, 5, 2, 3)),
    ("engineering_office", "design", (4, 5, 4, 2, 2, 1, 5, 3)),
    ("customer_support", "service", (4, 3, 5, 2, 2, 4, 2, 5)),
    ("manufacturing_planning", "planning", (2, 4, 3, 5, 5, 2, 3, 3)),
    ("commercial_reporting", "accounts", (4, 2, 2, 3, 6, 5, 3, 2)),
    ("internal_identity_services", "directory", (2, 4, 3, 7, 3, 2, 4, 2)),
    ("application_delivery", "delivery", (2, 5, 3, 2, 3, 4, 7, 4)),
    ("device_research_lab", "specimen", (6, 5, 4, 2, 2, 3)),
    ("science_data_platform", "cohort", (2, 3, 7, 5, 3, 2)),
    ("field_response_center", "casework", (3, 7, 3, 4, 2, 6)),
    ("digital_archive", "archive", (4, 2, 5, 5, 7, 3)),
)


def _sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _family(filepath):
    name = filepath.rsplit("/", 1)[-1]
    if name == "ecar.json":
        return "eCAR"
    if name == "windows_event_sysmon.xml":
        return "Sysmon"
    if name == "windows_event_security.xml":
        return "Security"
    if name == "syslog.log":
        return "syslog"
    if name == "web_access.log":
        return "Web"
    if name.endswith(".bash_history"):
        return "bash"
    return "Zeek"


class _Activity:
    """One bounded session, with a process graph and related business traffic."""

    def __init__(self, env, rng, seq, start, app, users, allocate, parent_pid):
        self.env, self.rng, self.seq = env, rng, seq
        self.start, self.app = start, app
        self.users = users
        self.allocate = allocate
        self.parent_pid = parent_pid
        self.events = []
        self.session = "0x" + _sha(f"{env.salt}/{seq}/{start}")[:9]
        self.job = _sha(f"{env.salt}/job/{seq}")[:12]
        self.public = rng.choice(("192.0.2", "198.51.100", "203.0.113")) + "." + str(rng.randrange(2, 254))
        self.public_host = rng.choice(("packages", "portal", "objects", "support", "relay", "metrics")) + f".{app}.example"

    def event(self, kind, host, delay, **values):
        session = "0x3e7" if host not in {"linux", "db"} and str(values.get("user", "")).upper() in {"SYSTEM", "NT AUTHORITY\\SYSTEM"} else self.session
        row = {"kind": kind, "host": host, "t": self.start + delay,
               "step": None, "ta": [], "logon_id": session, **values}
        self.events.append(row)
        return row

    def pid(self, host):
        return self.allocate(host, self.start)

    def process(self, host, delay, image, cmd, parent, ppid, user=None, history=False, **values):
        pid = values.pop("pid", None) or self.pid(host)
        if user is None:
            user = self.users[0] if host not in {"linux", "db"} else self.users[1]
        if history:
            values["sources"] = ["ecar", "bash"]
        if not any(item.get("pid") == ppid and item["host"] == host and item["kind"] in {"process", "login"} for item in self.events):
            ppid = self.parent_pid(host, parent, ppid)
        self.event("process", host, delay, pid=pid, ppid=ppid, image=image,
                   cmd=cmd, parent=parent, user=user, **values)
        return pid

    def file(self, host, delay, pid, image, path, action="CREATE", user=None):
        values = {"sources": ["ecar"]} if action in {"READ", "DELETE"} else {}
        self.event("file", host, delay, pid=pid, image=image, path=path,
                   action=action, user=user or (self.users[1] if host in {"linux", "db"} else self.users[0]), **values)

    def network(self, host, delay, pid, image, dst=None, port=443, **values):
        if dst is None:
            dst = self.public
        values.setdefault("duration", round(self.rng.uniform(.035, 18.7), 6))
        values.setdefault("body_bytes", self.rng.randrange(64, 16384))
        values.setdefault("response_bytes", self.rng.randrange(512, 262144))
        if port in {443, 8443, 9443}:
            values.setdefault("sni", self.public_host)
        self.event("network", host, delay, pid=pid, image=image, dst=dst,
                   port=port, **values)

    def dns(self, host, delay, pid, image, query=None, answer=None, **values):
        self.event("dns", host, delay, pid=pid, image=image,
                   query=query or self.public_host, answers=[answer or self.public], **values)

    def login(self, host, delay, user, src=None, pid=None, **values):
        self.event("login", host, delay, user=user, src=src or self.env.ips["ws2"],
                   pid=pid or self.pid(host), **values)

    def end(self, host, delay, pid, image, user=None):
        self.event("end", host, delay, pid=pid, image=image,
                   user=user or (self.users[1] if host in {"linux", "db"} else self.users[0]))

    def syslog(self, host, delay, program, pid, message):
        self.event("syslog", host, delay, pid=pid, program=program, msg=message)

    def web(self, host, delay, uri, src=None, **values):
        self.event("web", host, delay, src=src or self.public, uri=uri,
                   bytes=self.rng.randrange(240, 12000), **values)


def _desktop(a):
    host = a.rng.choice(("ws", "ws2", "ws3"))
    user = a.users[0]
    a.login(host, 0, user, logon_type=2)
    explorer = r"C:\Windows\explorer.exe"
    office = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    p0 = a.process(host, 1, explorer, "explorer.exe", r"C:\Windows\System32\userinit.exe", 1080)
    document = rf"C:\Users\{user}\Documents\{a.app}-{a.job}.docx"
    p1 = a.process(host, 8, office, f'WINWORD.EXE "{document}"', explorer, p0)
    a.file(host, 9, p1, office, document, "READ")
    script = rf"C:\Users\{user}\AppData\Local\Temp\{a.job}\render.ps1"
    a.file(host, 11, p1, office, script)
    p2 = a.process(host, 12, shell, f'powershell.exe -NoProfile -File "{script}" -Input "{document}" -Format pdf', office, p1)
    output = document[:-5] + ".pdf"
    a.file(host, 20, p2, shell, output)
    a.dns(host, 23, p2, shell)
    a.network(host, 24, p2, shell, uri=f"/documents/{a.job}", method="PUT", body_bytes=a.rng.randrange(20480, 500000))
    a.end(host, 30, p2, shell)
    a.end(host, 80, p1, office)
    a.end(host, 90, p0, explorer)
    return a.events


def _rollout(a):
    host = a.rng.choice(("ws", "ws2", "fs", "web"))
    agent = r"C:\Program Files\Endpoint Management\worker.exe"
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    installer = r"C:\Windows\System32\msiexec.exe"
    p0 = a.process(host, 0, agent, f'worker.exe --job {a.job} --channel stable', r"C:\Windows\System32\services.exe", 736, user="SYSTEM")
    root = rf"C:\ProgramData\{a.app}\Cache\{a.job}"
    p1 = a.process(host, 1, shell, f'powershell.exe -NoProfile -Command "Invoke-WebRequest https://{a.public_host}/packages/{a.job}.msi -OutFile {root}\\client.msi"', agent, p0, user="SYSTEM")
    a.dns(host, 2, p1, shell)
    a.network(host, 3, p1, shell, uri=f"/packages/{a.job}.msi", response_bytes=a.rng.randrange(100000, 18000000))
    a.file(host, 7, p1, shell, root + r"\client.msi", user="SYSTEM")
    p2 = a.process(host, 8, shell, f'powershell.exe -NoProfile -Command "Get-AuthenticodeSignature \'{root}\\client.msi\'"', agent, p0, user="SYSTEM")
    p3 = a.process(host, 10, installer, f'msiexec.exe /i "{root}\\client.msi" /qn /l*v "{root}\\install.log"', agent, p0, user="SYSTEM")
    a.file(host, 14, p3, installer, rf"C:\Program Files\{a.app}\agentcore.dll", user="SYSTEM")
    a.event("module", host, 15, pid=p3, image=installer, path=rf"C:\Program Files\{a.app}\agentcore.dll", signed=True, signer="Enterprise Code Signing", user="SYSTEM")
    a.file(host, 18, p3, installer, root + r"\install.log", user="SYSTEM")
    a.network(host, 23, p0, agent, uri=f"/jobs/{a.job}/status", method="POST", body_bytes=a.rng.randrange(600, 2000))
    a.end(host, 25, p2, shell, "SYSTEM")
    a.end(host, 26, p3, installer, "SYSTEM")
    a.end(host, 27, p1, shell, "SYSTEM")
    a.end(host, 29, p0, agent, "SYSTEM")
    return a.events


def _diagnostics(a):
    host = a.rng.choice(("ws", "ws2", "fs", "mail"))
    user = a.users[2]
    shell, cmd = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"C:\Windows\System32\cmd.exe"
    a.login(host, 0, user, logon_type=3, privileged=True)
    p0 = a.process(host, 1, shell, rf'powershell.exe -NoProfile -File C:\ProgramData\{a.app}\Support\collect.ps1 -Case {a.job}', r"C:\Windows\System32\wsmprovhost.exe", 4440, user=user)
    p1 = a.process(host, 3, cmd, "cmd.exe /c whoami /all & ipconfig /all & tasklist /svc", shell, p0, user=user)
    out = rf"C:\ProgramData\{a.app}\Support\{a.job}.zip"
    a.file(host, 8, p0, shell, out, user=user)
    a.event("win_event", host, 10, event_id=4663, data={"SubjectUserName": user, "SubjectLogonId": a.session, "ObjectType": "File", "ObjectName": out, "ProcessId": hex(p0), "ProcessName": shell, "AccessMask": "0x1", "AccessList": "%%4416"})
    a.dns(host, 11, p0, shell)
    a.network(host, 13, p0, shell, uri=f"/cases/{a.job}/attachments", method="POST", body_bytes=a.rng.randrange(100000, 8000000))
    a.file(host, 18, p0, shell, out, "DELETE", user)
    a.end(host, 20, p1, cmd, user)
    a.end(host, 22, p0, shell, user)
    return a.events


def _directory(a):
    host, user = "dc", a.users[3]
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    a.login(host, 0, user, src=a.env.ips["ws2"], logon_type=3)
    p0 = a.process(host, 2, shell, rf'powershell.exe -NoProfile -File C:\ProgramData\{a.app}\Export-Directory.ps1 -Run {a.job}', r"C:\Windows\System32\taskeng.exe", 5420, user=user)
    p1 = a.process(host, 4, r"C:\Windows\System32\dsquery.exe", "dsquery.exe user -limit 0", shell, p0, user=user)
    a.event("win_event", host, 7, event_id=4662, data={"SubjectUserSid": "S-1-5-21-1447-8832-1519-1320", "SubjectUserName": user, "SubjectDomainName": a.env.domain, "SubjectLogonId": a.session, "ObjectServer": "DS", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "ObjectName": f"CN=Users,DC={a.env.domain.split('.')[0]},DC=local", "OperationType": "Object Access", "HandleId": "0x0", "AccessList": "%%7684", "AccessMask": "0x10", "Properties": "Read Property"})
    a.file(host, 9, p0, shell, rf"C:\ProgramData\{a.app}\Exports\directory-{a.job}.csv", user=user)
    a.network(host, 10, p0, shell, dst=a.env.ips["fs"], port=445, service="smb", body_bytes=a.rng.randrange(8000, 400000), response_bytes=4360)
    a.end(host, 12, p1, r"C:\Windows\System32\dsquery.exe", user)
    a.end(host, 14, p0, shell, user)
    return a.events


def _backup(a):
    host, user = "db", a.users[4]
    root = a.rng.choice((f"/var/backups/{a.app}", f"/var/tmp/.{a.app}", f"/srv/{a.app}/exports"))
    a.syslog(host, 0, "CRON", 901, f"({user}) CMD (/opt/{a.app}/bin/snapshot --run {a.job})")
    p0 = a.process(host, 1, "/bin/sh", f"/bin/sh /opt/{a.app}/bin/snapshot --run {a.job}", "/usr/sbin/cron", 901, user=user)
    p1 = a.process(host, 3, "/usr/bin/pg_dump", f"pg_dump -Fc -d {a.app} -f {root}/{a.job}.dump", "/bin/sh", p0, user=user)
    a.file(host, 4, p1, "/usr/bin/pg_dump", f"/etc/{a.app}/database.conf", "READ", user)
    a.file(host, 12, p1, "/usr/bin/pg_dump", f"{root}/{a.job}.dump", user=user)
    p2 = a.process(host, 20, "/usr/bin/curl", f"curl --fail --upload-file {root}/{a.job}.dump https://{a.public_host}/snapshots/{a.job}", "/bin/sh", p0, user=user)
    a.dns(host, 21, p2, "/usr/bin/curl")
    a.network(host, 22, p2, "/usr/bin/curl", uri=f"/snapshots/{a.job}", method="PUT", body_bytes=a.rng.randrange(1000000, 60000000), response_bytes=280)
    a.syslog(host, 60, a.app + "-snapshot", p0, f"run={a.job} rows={a.rng.randrange(200, 50000)} destination={a.public_host} status=completed")
    a.end(host, 61, p1, "/usr/bin/pg_dump", user)
    a.end(host, 62, p2, "/usr/bin/curl", user)
    a.end(host, 63, p0, "/bin/sh", user)
    return a.events


def _web_export(a):
    host, user = "linux", a.users[5]
    a.web(host, 0, f"/api/{a.app}/exports/{a.job}", method="POST", status=202, ua="Mozilla/5.0")
    a.syslog(host, .2, a.app + "-api", 2400, f"request_id={a.job} route=export actor={a.users[0]} queue=reports")
    p0 = a.process(host, 1, "/usr/bin/python3", f"python3 /opt/{a.app}/workers/export.py --request {a.job}", "/usr/bin/python3", 2400, user=user)
    path = f"/var/tmp/.{a.app}/{a.job}.csv"
    a.file(host, 6, p0, "/usr/bin/python3", f"/srv/{a.app}/records/current.csv", "READ", user)
    a.file(host, 8, p0, "/usr/bin/python3", path, user=user)
    p1 = a.process(host, 10, "/usr/bin/gzip", f"gzip -f {path}", "/usr/bin/python3", p0, user=user)
    a.file(host, 12, p1, "/usr/bin/gzip", path + ".gz", user=user)
    a.dns(host, 13, p0, "/usr/bin/python3")
    a.network(host, 15, p0, "/usr/bin/python3", uri=f"/exports/{a.job}.csv.gz", method="PUT", body_bytes=a.rng.randrange(15000, 3000000))
    a.syslog(host, 19, a.app + "-api", p0, f"request_id={a.job} result=ready object={a.job}.csv.gz")
    a.web(host, 22, f"/api/{a.app}/exports/{a.job}", method="GET", status=200)
    a.end(host, 25, p1, "/usr/bin/gzip", user)
    a.end(host, 26, p0, "/usr/bin/python3", user)
    return a.events


def _release(a):
    host, user = "linux", a.users[6]
    a.web(host, 0, f"/hooks/releases/{a.job}", src=a.public, method="POST", status=202, ua="delivery-hook/3.2")
    a.syslog(host, 1, "release-runner", 4212, f"job={a.job} project={a.app} ref=refs/heads/release artifact=https://{a.public_host}/releases/{a.job}.tar.gz")
    p0 = a.process(host, 2, "/bin/bash", f"bash /opt/{a.app}/deploy/release.sh {a.job}", "/usr/bin/python3", 4212, user=user)
    p1 = a.process(host, 4, "/usr/bin/curl", f"curl -fsS https://{a.public_host}/releases/{a.job}.tar.gz -o /var/tmp/.{a.job}.tar.gz", "/bin/bash", p0, user=user)
    a.dns(host, 5, p1, "/usr/bin/curl")
    a.network(host, 6, p1, "/usr/bin/curl", uri=f"/releases/{a.job}.tar.gz", response_bytes=a.rng.randrange(50000, 25000000))
    a.file(host, 10, p1, "/usr/bin/curl", f"/var/tmp/.{a.job}.tar.gz", user=user)
    p2 = a.process(host, 12, "/usr/bin/sha256sum", f"sha256sum -c /opt/{a.app}/deploy/{a.job}.sha256", "/bin/bash", p0, user=user)
    a.syslog(host, 13, "release-runner", p0, f"job={a.job} digest={_sha(a.app + a.job)} verification=passed")
    p3 = a.process(host, 15, "/usr/bin/tar", f"tar -xzf /var/tmp/.{a.job}.tar.gz -C /opt/{a.app}/releases/{a.job}", "/bin/bash", p0, user=user)
    a.file(host, 17, p3, "/usr/bin/tar", f"/opt/{a.app}/releases/{a.job}/worker.py", user=user)
    a.syslog(host, 21, "release-runner", p0, f"job={a.job} release={a.job} phase=activated")
    for delay, pid, image in ((22, p1, "/usr/bin/curl"), (23, p2, "/usr/bin/sha256sum"), (24, p3, "/usr/bin/tar"), (25, p0, "/bin/bash")):
        a.end(host, delay, pid, image, user)
    return a.events


def _linux_operator(a):
    host, user = a.rng.choice(("linux", "db")), a.users[1]
    sshd = a.pid(host)
    a.process(host, -.1, "/usr/sbin/sshd", f"sshd: {user} [priv]", "/usr/sbin/sshd", 382, user="root", pid=sshd)
    a.login(host, 0, user, src=a.rng.choice((a.env.ips["ws"], a.public)), pid=sshd)
    p0 = a.process(host, 1, "/bin/bash", "-bash", "/usr/sbin/sshd", sshd, user=user)
    p1 = a.process(host, 4, "/usr/bin/find", f"find /srv/{a.app} -maxdepth 2 -type f -mtime -1", "/bin/bash", p0, user=user, history=True)
    p2 = a.process(host, 9, "/usr/bin/tar", f"tar -czf /var/tmp/.{a.job}.tgz /var/log/{a.app}", "/bin/bash", p0, user=user, history=True)
    a.file(host, 12, p2, "/usr/bin/tar", f"/var/tmp/.{a.job}.tgz", user=user)
    p3 = a.process(host, 15, "/usr/bin/curl", f"curl --fail -T /var/tmp/.{a.job}.tgz https://{a.public_host}/cases/{a.job}", "/bin/bash", p0, user=user, history=True)
    a.dns(host, 16, p3, "/usr/bin/curl")
    a.network(host, 17, p3, "/usr/bin/curl", uri=f"/cases/{a.job}", method="PUT", body_bytes=a.rng.randrange(40000, 12000000))
    a.syslog(host, 23, "sshd", sshd, f"pam_unix(sshd:session): session closed for user {user}")
    for delay, pid, image in ((24, p1, "/usr/bin/find"), (25, p2, "/usr/bin/tar"), (26, p3, "/usr/bin/curl"), (27, p0, "/bin/bash")):
        a.end(host, delay, pid, image, user)
    a.end(host, 28, sshd, "/usr/sbin/sshd", "root")
    return a.events


def _windows_build(a):
    host, user = "ws2", a.users[0]
    runner, compiler = r"C:\BuildTools\runner.exe", r"C:\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
    a.login(host, 0, user, src=a.env.ips["fs"], logon_type=4)
    p0 = a.process(host, 1, runner, f"runner.exe --pipeline {a.app} --build {a.job}", r"C:\Windows\System32\services.exe", 736, user=user)
    a.dns(host, 2, p0, runner)
    a.network(host, 3, p0, runner, uri=f"/source/{a.job}.zip", response_bytes=a.rng.randrange(100000, 12000000))
    a.file(host, 6, p0, runner, rf"D:\Build\{a.job}\source.zip", user=user)
    p1 = a.process(host, 8, compiler, rf'MSBuild.exe D:\Build\{a.job}\{a.app}.sln /p:Configuration=Release', runner, p0, user=user)
    result = rf"D:\Build\{a.job}\bin\{a.app}.dll"
    a.file(host, 14, p1, compiler, result, user=user)
    p2 = a.process(host, 16, r"C:\BuildTools\signtool.exe", f'signtool.exe sign /fd SHA256 /a "{result}"', compiler, p1, user=user)
    a.network(host, 18, p2, r"C:\BuildTools\signtool.exe", uri="/timestamp", method="POST", body_bytes=1634, response_bytes=2208)
    a.event("module", host, 20, pid=p1, image=compiler, path=result, user=user, signed=True, signer="Enterprise Code Signing")
    a.network(host, 26, p0, runner, uri=f"/artifacts/{a.job}/{a.app}.dll", method="PUT", body_bytes=a.rng.randrange(40000, 6000000))
    a.end(host, 28, p2, r"C:\BuildTools\signtool.exe", user)
    a.end(host, 29, p1, compiler, user)
    a.end(host, 30, p0, runner, user)
    return a.events


def _enrollment(a):
    host, user = a.rng.choice(("ws", "ws3", "fs")), a.users[2]
    image = r"C:\Windows\System32\deviceenroller.exe"
    a.login(host, 0, user, src=a.public, logon_type=10)
    p0 = a.process(host, 1, image, "deviceenroller.exe /c /AutoEnrollMDM", r"C:\Windows\System32\taskeng.exe", 4712, user=user)
    a.dns(host, 3, p0, image, query="enrollment." + a.app + ".example")
    a.network(host, 4, p0, image, sni="enrollment." + a.app + ".example", uri="/enrollment/Discovery.svc", method="POST", body_bytes=2486, response_bytes=5910)
    a.event("registry", host, 10, pid=p0, image=image, user=user, path=rf"HKLM\SOFTWARE\Microsoft\Enrollments\{a.job}\EnrollmentState", value="1")
    a.file(host, 12, p0, image, rf"C:\ProgramData\{a.app}\Enrollment\{a.job}.xml", user=user)
    boundary = datetime.fromtimestamp(a.env.start + a.start + 86400, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    a.event("win_event", host, 14, event_id=4698, data={"SubjectUserName": user, "SubjectLogonId": a.session, "TaskName": rf"\Microsoft\Windows\EnterpriseMgmt\{a.job}\Schedule #1", "TaskContent": f'<Task version="1.4"><Triggers><TimeTrigger><StartBoundary>{boundary}</StartBoundary></TimeTrigger></Triggers><Actions Context="Author"><Exec><Command>{image}</Command><Arguments>/c /AutoEnrollMDM</Arguments></Exec></Actions></Task>'})
    a.network(host, 20, p0, image, sni="enrollment." + a.app + ".example", uri="/enrollment/status", method="POST", body_bytes=902, response_bytes=348)
    a.end(host, 25, p0, image, user)
    return a.events


def _research(a):
    host, user = "linux", a.users[1]
    sshd = a.pid(host)
    a.process(host, -.1, "/usr/sbin/sshd", f"sshd: {user} [priv]", "/usr/sbin/sshd", 382, user="root", pid=sshd)
    a.login(host, 0, user, src=a.public, pid=sshd)
    p0 = a.process(host, 1, "/bin/bash", "-bash", "/usr/sbin/sshd", sshd, user=user)
    p1 = a.process(host, 4, "/usr/bin/python3", f"python3 /srv/{a.app}/notebooks/aggregate.py --cohort {a.job} --output /var/tmp/.{a.job}.parquet", "/bin/bash", p0, user=user, history=True)
    a.file(host, 8, p1, "/usr/bin/python3", f"/srv/{a.app}/input/{a.job}.csv", "READ", user)
    a.file(host, 13, p1, "/usr/bin/python3", f"/var/tmp/.{a.job}.parquet", user=user)
    a.dns(host, 15, p1, "/usr/bin/python3")
    a.network(host, 17, p1, "/usr/bin/python3", uri=f"/datasets/{a.job}.parquet", method="PUT", body_bytes=a.rng.randrange(400000, 15000000))
    a.syslog(host, 22, "notebook-kernel", p1, f"execution_id={a.job} output_rows={a.rng.randrange(300, 40000)} kernel=python3 status=idle")
    a.web(host, 23, f"/api/kernels/{a.job}/status", method="GET", ua="JupyterLab/4.2", status=200)
    a.end(host, 26, p1, "/usr/bin/python3", user)
    a.syslog(host, 28, "sshd", sshd, f"pam_unix(sshd:session): session closed for user {user}")
    a.end(host, 29, p0, "/bin/bash", user)
    a.end(host, 30, sshd, "/usr/sbin/sshd", "root")
    return a.events


def _recovery(a):
    host, user = "db", a.users[4]
    a.syslog(host, 0, "postgres", 3124, f"starting recovery for timeline {a.rng.randrange(2, 20)} restore_job={a.job}")
    p0 = a.process(host, 1, "/usr/bin/pg_basebackup", f"pg_basebackup -h {a.env.ips['linux']} -D /srv/{a.app}/replica -X stream -U {user}", "/usr/lib/systemd/systemd", 1, user=user)
    a.network(host, 3, p0, "/usr/bin/pg_basebackup", dst=a.env.ips["linux"], port=5432, service="postgresql", body_bytes=3480, response_bytes=a.rng.randrange(8000000, 90000000))
    a.file(host, 12, p0, "/usr/bin/pg_basebackup", f"/srv/{a.app}/replica/backup_manifest", user=user)
    p1 = a.process(host, 15, "/usr/bin/pg_verifybackup", f"pg_verifybackup /srv/{a.app}/replica", "/usr/lib/systemd/systemd", 1, user=user)
    a.file(host, 17, p1, "/usr/bin/pg_verifybackup", f"/srv/{a.app}/replica/backup_manifest", "READ", user)
    a.syslog(host, 19, "postgres", p0, f"restore_job={a.job} consistent recovery state reached; waiting for WAL from upstream")
    a.network(host, 24, p0, "/usr/bin/pg_basebackup", dst=a.env.ips["linux"], port=5432, service="postgresql", body_bytes=932, response_bytes=a.rng.randrange(200000, 1200000))
    a.end(host, 32, p1, "/usr/bin/pg_verifybackup", user)
    a.end(host, 34, p0, "/usr/bin/pg_basebackup", user)
    return a.events


def _media(a):
    host, user = "linux", a.users[5]
    a.web(host, 0, f"/v2/uploads/{a.job}/complete", method="POST", status=202, ua="MediaPortal/2.7")
    a.syslog(host, 1, "media-queue", 2802, f"asset_id={a.job} profile=h264_720p source=https://{a.public_host}/incoming/{a.job}.mov")
    p0 = a.process(host, 2, "/usr/bin/ffmpeg", f"ffmpeg -i https://{a.public_host}/incoming/{a.job}.mov -c:v libx264 /var/tmp/.{a.job}.mp4", "/usr/bin/python3", 2802, user=user)
    a.dns(host, 3, p0, "/usr/bin/ffmpeg")
    a.network(host, 4, p0, "/usr/bin/ffmpeg", uri=f"/incoming/{a.job}.mov", response_bytes=a.rng.randrange(2000000, 80000000))
    a.file(host, 20, p0, "/usr/bin/ffmpeg", f"/var/tmp/.{a.job}.mp4", user=user)
    p1 = a.process(host, 24, "/usr/bin/curl", f"curl -f -T /var/tmp/.{a.job}.mp4 https://{a.public_host}/renditions/{a.job}.mp4", "/usr/bin/python3", 2802, user=user)
    a.network(host, 26, p1, "/usr/bin/curl", uri=f"/renditions/{a.job}.mp4", method="PUT", body_bytes=a.rng.randrange(800000, 25000000), response_bytes=422)
    a.syslog(host, 31, "media-queue", 2802, f"asset_id={a.job} variant=720p state=published")
    a.web(host, 33, f"/v2/assets/{a.job}/renditions", method="GET", status=200)
    a.end(host, 35, p0, "/usr/bin/ffmpeg", user)
    a.end(host, 36, p1, "/usr/bin/curl", user)
    return a.events


def _incident(a):
    host, user = a.rng.choice(("ws", "ws2", "mail", "fs")), a.users[6]
    collector = r"C:\Program Files\Response Tools\collector.exe"
    tool = r"C:\Windows\System32\wevtutil.exe"
    a.login(host, 0, user, src=a.env.ips["ws3"], privileged=True)
    p0 = a.process(host, 1, collector, rf'collector.exe --case {a.job} --output C:\ProgramData\{a.app}\Cases\{a.job}', r"C:\Windows\System32\wsmprovhost.exe", 4440, user=user)
    p1 = a.process(host, 3, tool, rf"wevtutil.exe epl Security C:\ProgramData\{a.app}\Cases\{a.job}\Security.evtx /ow:true", collector, p0, user=user)
    a.file(host, 8, p1, tool, rf"C:\ProgramData\{a.app}\Cases\{a.job}\Security.evtx", user=user)
    a.event("access", host, 10, pid=p0, image=collector, target_pid=688, target_image=r"C:\Windows\System32\lsass.exe", mask="0x1010", call_trace=r"C:\Windows\SYSTEM32\ntdll.dll+9d124|C:\Windows\System32\KERNELBASE.dll+2ac12", user=user)
    a.file(host, 14, p0, collector, rf"C:\ProgramData\{a.app}\Cases\{a.job}\memory-metadata.json", user=user)
    a.dns(host, 15, p0, collector)
    a.network(host, 17, p0, collector, uri=f"/evidence/{a.job}", method="POST", body_bytes=a.rng.randrange(200000, 16000000))
    a.end(host, 23, p1, tool, user)
    a.end(host, 25, p0, collector, user)
    return a.events


_FACTORIES = dict(zip(DEVELOPMENT_TEMPLATES + HOLDOUT_TEMPLATES, (
    _desktop, _rollout, _diagnostics, _directory, _backup, _web_export,
    _release, _linux_operator, _windows_build, _enrollment, _research,
    _recovery, _media, _incident,
)))


def build_background(env, scene_number, seed, target_records=200000, renderer_class=None):
    """Return complete normal activities and auditable provenance information.

    The returned record count can exceed ``target_records`` by the final complete
    activity. For tiny smoke tests we first emit three complementary activities
    to ensure every required log family exists. No official logs are read.
    """
    if target_records < 1:
        raise ValueError("target_records must be positive")
    if renderer_class is None:
        from generate_synthetic import Renderer
        renderer_class = Renderer
    profile, app, weights = PROFILES[(scene_number - 1) % len(PROFILES)]
    holdout = scene_number >= 9
    templates = HOLDOUT_TEMPLATES if holdout else DEVELOPMENT_TEMPLATES
    mandatory = ("windows_build_and_sign", "research_etl", "media_transcoding") if holdout else (
        "package_rollout", "interactive_linux_maintenance", "web_order_export")
    namespace = "research" if holdout else "operations"
    user_base = _sha(f"{seed}/{scene_number}/{namespace}")[:5]
    users = (f"analyst.{user_base}", f"operator.{user_base}", f"engineer.{user_base}",
             f"directory.{user_base}", f"storage.{user_base}", f"service.{user_base}", f"release.{user_base}")
    rng = random.Random(f"{seed}/native-background/{scene_number}")
    reserved = {role: set(pids) for role, pids in getattr(env, "reserved_pids", {}).items()}
    busy = defaultdict(lambda: defaultdict(list))
    parents = {}
    def parent_pid(role, image, preferred):
        key = (role, image)
        if key not in parents:
            blocked = reserved.setdefault(role, set())
            candidate = preferred
            while candidate in blocked or candidate in busy[role]:
                candidate = rng.randrange(100, 1900)
            parents[key] = candidate
            blocked.add(candidate)
        return parents[key]
    # The same numeric PID range is used by challenge recipes. Live background
    # activities cannot reuse a PID; reuse after process lifetime is intentional.
    def allocate(role, start):
        blocked = reserved.get(role, set())
        for _ in range(100000):
            pid = rng.randrange(2000, 60000)
            if role not in {"linux", "db"}:
                pid -= pid % 4
            starts = busy[role][pid]
            slot = bisect_left(starts, start)
            clear_left = slot == 0 or starts[slot - 1] + 120 <= start
            clear_right = slot == len(starts) or start + 120 <= starts[slot]
            if pid not in blocked and clear_left and clear_right:
                insort(starts, start)
                return pid
        raise RuntimeError(f"Could not allocate a live PID for {role}")

    grouped = defaultdict(list)
    families, counts, logical_counts, account_counts = Counter(), Counter(), Counter(), Counter()
    context_activity_count = 0
    count, seq, max_chain = 0, 0, 0
    duration = float(getattr(env, "window_seconds", 14 * 86400))
    start_min, start_max = None, None
    while count < target_records or seq < len(mandatory):
        name = mandatory[seq] if seq < len(mandatory) else rng.choices(templates, weights=weights, k=1)[0]
        # An irrational rotation covers the entire observation window even for
        # small smoke samples, without truncating long-duration workloads.
        phase = (seq * .618033988749895) % 1
        start = max(0, min(duration - 180, phase * (duration - 300) + rng.uniform(0, 25)))
        activity_users = list(users)
        context_users = getattr(env, "context_users", {})
        use_context = rng.random() < .65
        if use_context:
            for platform, positions in (("windows", (0, 2, 3)), ("linux", (1, 4, 5))):
                candidates = context_users.get(platform, [])
                if candidates:
                    for position in positions:
                        activity_users[position] = rng.choice(candidates)
            candidates = context_users.get("windows" if name == "incident_collection" else "linux", [])
            if candidates:
                activity_users[6] = rng.choice(candidates)
            if any(context_users.values()):
                context_activity_count += 1
        activity = _Activity(env, rng, seq, round(start, 6), app, activity_users, allocate, parent_pid)
        specs = _FACTORIES[name](activity)
        renderer = renderer_class(env, specs)
        emitted = 0
        for event in specs:
            if event.get("user"):
                account_counts[event["user"]] += 1
            for filepath, ts, raw in renderer.render(event):
                grouped[filepath].append((ts, raw))
                families[_family(filepath)] += 1
                emitted += 1
                start_min = ts if start_min is None else min(start_min, ts)
                start_max = ts if start_max is None else max(start_max, ts)
        count += emitted
        max_chain = max(max_chain, emitted)
        counts[name] += 1
        logical_counts[name] += len(specs)
        seq += 1
    required = {"eCAR", "Sysmon", "Security", "Zeek", "syslog", "Web", "bash"}
    if required - families.keys():
        raise ValueError(f"Background missing log families: {required - families.keys()}")
    return grouped, {
        "kind": "native_simulated_business_workloads",
        "reads_official_data": False,
        "reused_official_records": 0,
        "real_capture": False,
        "profile": profile,
        "application": app,
        "split_template_group": "holdout" if holdout else "development",
        "workload_template_ids": sorted(counts),
        "workload_template_counts": dict(sorted(counts.items())),
        "logical_event_counts": dict(sorted(logical_counts.items())),
        "activities": seq,
        "requested_records": target_records,
        "records": count,
        "last_activity_preserved": True,
        "maximum_activity_records": max_chain,
        "source_family_counts": dict(sorted(families.items())),
        "window_seconds": duration,
        "observed_start": start_min,
        "observed_end": start_max,
        "accounts": sorted(account_counts),
        "account_event_counts": dict(sorted(account_counts.items())),
        "context_account_activities": context_activity_count,
        "pid_policy": "Random 2000..59999, Windows aligned to four; shared range with recipes; reserved recipe PIDs excluded; no reuse within 120-second active window.",
        "limitations": [
            "All telemetry is simulated, not independently executed and captured.",
            "Development and holdout use disjoint workload templates and account sets, but share renderer and operating-system conventions.",
            "Background does not reproduce the unknown B-board distribution.",
        ],
    }
