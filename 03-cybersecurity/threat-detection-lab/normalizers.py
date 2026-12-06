"""Raw telemetry normalizers for the OCSF-aligned field contract.

Four synthetic sources (Linux auth syslog, Combined Log Format web access,
Windows Security JSON and firewall JSON) are mapped onto one flat canonical
event. Rules are authored against that contract only, never against a vendor
field name, so a new source is a new normalizer and not a rule rewrite.

Canonical fields (dotted paths resolved by rules_lib.field):
    time              epoch milliseconds, integer
    ts                ISO-8601 UTC string
    class_uid         OCSF event class identifier
    class_name        OCSF event class name
    activity_name     normalized activity label
    source            logical source name
    outcome           success | failure | blocked | allowed | unknown
    host.name         observing or affected asset
    actor.user        subject performing the activity
    target.user       object of the activity, when different
    src_ip dst_ip     endpoint addresses
    dst_port proto    network destination
    process.name      process or service name
    process.cmdline   full command line
    file.path         file touched by the activity
    http.method http.path http.status http.user_agent
    bytes_out         egress volume in bytes
    event_code        native source event identifier
    message           short human readable summary
    raw               original line, retained for evidence
    line              1-based offset inside its source file
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

# OCSF 1.9 event classes used by this lab. The mapping is a documented subset:
# only the attributes the detections consume are populated. See
# docs/ocsf-mapping.md for the scope and the known simplifications.
CLASSES = {
    1001: "File System Activity",
    1007: "Process Activity",
    3001: "Account Change",
    3002: "Authentication",
    4001: "Network Activity",
    4002: "HTTP Activity",
}

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>[\w.-]+)\s(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")

CLF = re.compile(
    r'^(?P<ip>\S+)\s\S+\s(?P<user>\S+)\s\[(?P<ts>[^\]]+)\]\s'
    r'"(?P<method>[A-Z]+)\s(?P<path>\S+)\s(?P<proto>[^"]*)"\s'
    r'(?P<status>\d{3})\s(?P<bytes>\d+|-)'
    r'(?:\s"(?P<ref>[^"]*)"\s"(?P<ua>[^"]*)")?\s*$')

SSH_FAIL = re.compile(
    r"^Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)")
SSH_OK = re.compile(
    r"^Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)")
SUDO = re.compile(
    r"^\s*(?P<user>\S+)\s*:.*?(?:USER=(?P<target>\S+)\s*;\s*)?COMMAND=(?P<cmd>.+)$")
SUDO_FAIL = re.compile(r"^\s*(?P<user>\S+)\s*:\s*(?:\d+ incorrect password attempts"
                       r"|user NOT in sudoers)")
USERADD = re.compile(r"new user: name=(?P<user>[^,]+)")
GROUPADD = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
CRONTAB = re.compile(r"^\((?P<actor>[^)]+)\)\s(?P<op>REPLACE|LIST|DELETE)\s"
                     r"\((?P<target>[^)]+)\)")

FILE_HINTS = ("/etc/shadow", "/etc/passwd", "/etc/sudoers", "/root/.ssh",
              "/var/log", "/etc/crontab", "/etc/ssh/sshd_config")

WINDOWS_ACTIVITY = {
    4624: ("Authentication", 3002, "Logon", "success"),
    4625: ("Authentication", 3002, "Logon", "failure"),
    4648: ("Authentication", 3002, "Explicit Credential Logon", "success"),
    4672: ("Authentication", 3002, "Special Privileges Assigned", "success"),
    4688: ("Process Activity", 1007, "Process Launch", "success"),
    4720: ("Account Change", 3001, "Create", "success"),
    4728: ("Account Change", 3001, "Add Member To Group", "success"),
    4732: ("Account Change", 3001, "Add Member To Group", "success"),
    1102: ("Account Change", 3001, "Audit Log Cleared", "success"),
}


class TelemetryError(ValueError):
    """Raised when a raw record cannot be normalized deterministically."""


def _event(time_ms, iso, class_uid, activity, source, line, raw, **fields):
    event = {
        "time": time_ms, "ts": iso, "class_uid": class_uid,
        "class_name": CLASSES[class_uid], "activity_name": activity,
        "source": source, "line": line, "raw": raw,
        "outcome": "unknown", "host.name": "", "actor.user": "",
        "target.user": "", "src_ip": "", "dst_ip": "", "dst_port": 0,
        "proto": "", "process.name": "", "process.cmdline": "",
        "file.path": "", "http.method": "", "http.path": "",
        "http.status": 0, "http.user_agent": "", "bytes_out": 0,
        "event_code": "", "message": "",
    }
    for key, value in fields.items():
        if key not in event:
            raise TelemetryError(f"unknown canonical field: {key}")
        event[key] = value
    return event


def _epoch(dt):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return int(dt.timestamp() * 1000), dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso(value):
    text = str(value).strip().replace("Z", "+00:00")
    try:
        return _epoch(datetime.fromisoformat(text))
    except ValueError as exc:
        raise TelemetryError(f"invalid timestamp: {value}") from exc


def _first_path(text):
    for hint in FILE_HINTS:
        if hint in text:
            return hint
    return ""


def linux_auth(lines, year):
    """Normalize Linux authentication syslog.

    Syslog carries no year, so the caller supplies it explicitly; the engine
    refuses to infer one because an inferred year silently shifts windows.
    """
    events = []
    for number, raw in enumerate(lines, 1):
        raw = raw.rstrip("\n")
        if not raw.strip():
            continue
        match = SYSLOG.match(raw)
        if not match:
            raise TelemetryError(f"linux_auth:{number}: unparsable syslog line")
        month = MONTHS.get(match["mon"])
        if not month:
            raise TelemetryError(f"linux_auth:{number}: invalid month")
        hour, minute, second = (int(p) for p in match["time"].split(":"))
        time_ms, iso = _epoch(datetime(year, month, int(match["day"]),
                                       hour, minute, second))
        host, prog, msg = match["host"], match["prog"], match["msg"]
        push = lambda cls, act, **f: events.append(  # noqa: E731
            _event(time_ms, iso, cls, act, "linux_auth", number, raw, **f))

        if prog.startswith("sshd"):
            hit = SSH_FAIL.match(msg)
            if hit:
                push(3002, "Logon", outcome="failure", **{
                    "host.name": host, "actor.user": hit["user"],
                    "src_ip": hit["ip"], "dst_port": 22, "proto": "tcp",
                    "process.name": "sshd", "event_code": "sshd_failed",
                    "message": f"failed {hit['method']} for {hit['user']}"})
                continue
            hit = SSH_OK.match(msg)
            if hit:
                push(3002, "Logon", outcome="success", **{
                    "host.name": host, "actor.user": hit["user"],
                    "src_ip": hit["ip"], "dst_port": 22, "proto": "tcp",
                    "process.name": "sshd", "event_code": "sshd_accepted",
                    "message": f"accepted {hit['method']} for {hit['user']}"})
                continue
        if prog.startswith("sudo"):
            hit = SUDO_FAIL.match(msg)
            if hit:
                push(1007, "Privilege Escalation", outcome="failure", **{
                    "host.name": host, "actor.user": hit["user"],
                    "process.name": "sudo", "event_code": "sudo_denied",
                    "message": "sudo denied"})
                continue
            hit = SUDO.match(msg)
            if hit:
                cmd = hit["cmd"].strip()
                push(1007, "Privilege Escalation", outcome="success", **{
                    "host.name": host, "actor.user": hit["user"],
                    "target.user": (hit["target"] or "root"),
                    "process.name": "sudo", "process.cmdline": cmd,
                    "file.path": _first_path(cmd),
                    "event_code": "sudo_command",
                    "message": f"sudo {cmd[:80]}"})
                continue
        if prog.startswith("useradd"):
            hit = USERADD.search(msg)
            if hit:
                push(3001, "Create", outcome="success", **{
                    "host.name": host, "actor.user": "root",
                    "target.user": hit["user"].strip(),
                    "process.name": "useradd", "event_code": "useradd",
                    "message": f"created local account {hit['user'].strip()}"})
                continue
        if prog.startswith(("usermod", "gpasswd")):
            hit = GROUPADD.search(msg)
            if hit:
                push(3001, "Add Member To Group", outcome="success", **{
                    "host.name": host, "actor.user": "root",
                    "target.user": hit["user"], "process.name": prog,
                    "process.cmdline": f"group={hit['group']}",
                    "event_code": "group_add",
                    "message": f"{hit['user']} added to {hit['group']}"})
                continue
        if prog.startswith("crontab"):
            hit = CRONTAB.match(msg)
            if hit:
                push(1007, "Scheduled Job Modified", outcome="success", **{
                    "host.name": host, "actor.user": hit["actor"],
                    "target.user": hit["target"], "process.name": "crontab",
                    "process.cmdline": f"crontab {hit['op']}",
                    "file.path": "/etc/crontab", "event_code": "crontab",
                    "message": f"crontab {hit['op']} for {hit['target']}"})
                continue
        if prog.startswith("systemd"):
            push(1007, "Service State Change", outcome="success", **{
                "host.name": host, "process.name": "systemd",
                "process.cmdline": msg, "event_code": "systemd",
                "message": msg[:120]})
            continue
        push(1007, "Log Record", **{
            "host.name": host, "process.name": prog,
            "process.cmdline": msg, "event_code": prog,
            "message": msg[:120]})
    return events


def web_access(lines, host):
    """Normalize Apache/nginx Combined Log Format access logs."""
    events = []
    for number, raw in enumerate(lines, 1):
        raw = raw.rstrip("\n")
        if not raw.strip():
            continue
        match = CLF.match(raw)
        if not match:
            raise TelemetryError(f"web_access:{number}: unparsable access line")
        try:
            stamp = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError as exc:
            raise TelemetryError(f"web_access:{number}: invalid timestamp") from exc
        time_ms, iso = _epoch(stamp)
        status = int(match["status"])
        events.append(_event(
            time_ms, iso, 4002, "HTTP Request", "web_access", number, raw,
            outcome="success" if status < 400 else "failure",
            **{"host.name": host, "src_ip": match["ip"],
               "actor.user": "" if match["user"] == "-" else match["user"],
               "http.method": match["method"], "http.path": match["path"],
               "http.status": status, "http.user_agent": match["ua"] or "",
               "bytes_out": 0 if match["bytes"] == "-" else int(match["bytes"]),
               "dst_port": 443, "proto": "tcp", "event_code": str(status),
               "message": f'{match["method"]} {match["path"][:90]} {status}'}))
    return events


def windows_security(lines):
    """Normalize Windows Security channel records supplied as JSON lines."""
    events = []
    for number, raw in enumerate(lines, 1):
        raw = raw.rstrip("\n")
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TelemetryError(f"windows_security:{number}: invalid JSON") from exc
        if not isinstance(record, dict):
            raise TelemetryError(f"windows_security:{number}: object expected")
        code = record.get("EventID")
        if code not in WINDOWS_ACTIVITY:
            raise TelemetryError(f"windows_security:{number}: unmapped EventID {code}")
        _, class_uid, activity, outcome = WINDOWS_ACTIVITY[code]
        time_ms, iso = _iso(record.get("TimeCreated", ""))
        events.append(_event(
            time_ms, iso, class_uid, activity, "windows_security", number, raw,
            outcome=outcome,
            **{"host.name": record.get("Computer", ""),
               "actor.user": record.get("SubjectUserName", "") or record.get(
                   "TargetUserName", ""),
               "target.user": record.get("TargetUserName", ""),
               "src_ip": record.get("IpAddress", ""),
               "process.name": record.get("ProcessName", ""),
               "process.cmdline": record.get("CommandLine", ""),
               "event_code": str(code),
               "message": f"EventID {code} {activity}"}))
    return events


def firewall(lines):
    """Normalize perimeter firewall session records supplied as JSON lines."""
    events = []
    for number, raw in enumerate(lines, 1):
        raw = raw.rstrip("\n")
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TelemetryError(f"firewall:{number}: invalid JSON") from exc
        action = str(record.get("action", "")).lower()
        if action not in ("allow", "deny", "drop"):
            raise TelemetryError(f"firewall:{number}: invalid action")
        time_ms, iso = _iso(record.get("ts", ""))
        events.append(_event(
            time_ms, iso, 4001, "Traffic", "firewall", number, raw,
            outcome="allowed" if action == "allow" else "blocked",
            **{"host.name": record.get("device", ""),
               "src_ip": record.get("src_ip", ""),
               "dst_ip": record.get("dst_ip", ""),
               "dst_port": int(record.get("dst_port", 0)),
               "proto": str(record.get("proto", "tcp")).lower(),
               "bytes_out": int(record.get("bytes_out", 0)),
               "event_code": action,
               "message": f'{action} {record.get("src_ip","")} -> '
                          f'{record.get("dst_ip","")}:{record.get("dst_port",0)}'}))
    return events


def normalize(sources, year=2026, web_host="srv-web-01"):
    """Normalize every configured source and return one deterministic stream.

    `sources` maps a source name to a path. Ordering is (time, source, line)
    so that two runs over the same inputs always produce the same findings.
    """
    events = []
    for name, path in sorted(sources.items()):
        lines = path.read_text(encoding="utf-8").splitlines()
        if name == "linux_auth":
            events += linux_auth(lines, year)
        elif name == "web_access":
            events += web_access(lines, web_host)
        elif name == "windows_security":
            events += windows_security(lines)
        elif name == "firewall":
            events += firewall(lines)
        else:
            raise TelemetryError(f"unsupported source: {name}")
    events.sort(key=lambda e: (e["time"], e["source"], e["line"]))
    return events
