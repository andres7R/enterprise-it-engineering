"""Risk scoring, suppression and OCSF 1.9 Detection Finding emission.

A rule hit is not an alert. Between the two sit three things this module owns:
the asset context that makes a hit matter, the suppression register that keeps
known-good activity out of the queue, and the finding contract that lets a
platform consume the result without bespoke parsing.

Findings are emitted as OCSF Detection Finding, class_uid 2004, with
type_uid computed as class_uid * 100 + activity_id as the schema requires.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from rules_lib import (CONFIDENCE, SEVERITIES, TACTIC_NAMES, TACTIC_ORDER,
                       field, test_predicate)

PRODUCT = {"name": "Threat Detection Lab", "vendor_name": "Andrés Ramírez",
           "version": "1.0.0"}
OCSF_VERSION = "1.9.0"
ATTACK_VERSION = "19"

SEVERITY_ID = {"informational": 1, "low": 2, "medium": 3,
               "high": 4, "critical": 5}
CONFIDENCE_ID = {"low": 1, "medium": 2, "high": 3}
CRITICALITY = {"low": 0.85, "medium": 1.00, "high": 1.15, "critical": 1.30}
EXPOSURE = {"internal": 1.00, "partner": 1.05, "dmz": 1.10, "internet": 1.20}
DEVICE_RISK_ID = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# ATT&CK technique names for the subset this pack references. Kept local so a
# finding is readable without a network call to the ATT&CK catalogue.
TECHNIQUES = {
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1046": "Network Service Discovery",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1078.003": "Valid Accounts: Local Accounts",
    "T1083": "File and Directory Discovery",
    "T1098": "Account Manipulation",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1136.001": "Create Account: Local Account",
    "T1190": "Exploit Public-Facing Application",
    "T1489": "Service Stop",
    "T1505.003": "Server Software Component: Web Shell",
    "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1595.001": "Active Scanning: Scanning IP Blocks",
    "T1687": "Exploitation for Defense Impairment",
}
EVIDENCE_FIELDS = ("ts", "source", "host.name", "actor.user", "target.user",
                   "src_ip", "dst_ip", "dst_port", "process.name",
                   "process.cmdline", "file.path", "http.method", "http.path",
                   "http.status", "bytes_out", "outcome", "event_code")
MAX_EVIDENCE = 5


class SuppressionError(ValueError):
    """Raised when the suppression register is malformed."""


def _iso(time_ms):
    return datetime.fromtimestamp(time_ms / 1000, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def asset_context(assets, host):
    record = assets.get(host, {})
    return {
        "hostname": host,
        "criticality": record.get("criticality", "medium"),
        "exposure": record.get("exposure", "internal"),
        "environment": record.get("environment", "unknown"),
        "owner": record.get("owner", "unassigned"),
        "business_service": record.get("business_service", "unknown"),
    }


def risk_score(rule, context):
    """Deterministic 0-100 risk score.

    base severity x detection confidence x asset criticality x exposure. The
    factors are published in docs/architecture.md so an analyst can argue with
    the number instead of guessing how it was produced.
    """
    base = SEVERITIES[rule["severity"]]
    score = (base
             * CONFIDENCE[rule["confidence"]]
             * CRITICALITY[context["criticality"]]
             * EXPOSURE[context["exposure"]])
    return int(min(100, round(score)))


def validate_suppressions(register, today):
    """Validate the register and split it into active and expired entries."""
    if not isinstance(register, list):
        raise SuppressionError("suppression register must be a list")
    active, expired = [], []
    for index, entry in enumerate(register):
        if not isinstance(entry, dict):
            raise SuppressionError(f"suppression {index}: object expected")
        for key in ("id", "rule_ids", "predicate", "reason", "approved_by",
                    "expires"):
            if key not in entry:
                raise SuppressionError(f"suppression {index}: {key} required")
        predicate = entry["predicate"]
        if not isinstance(predicate, dict) or "field" not in predicate \
                or "op" not in predicate:
            raise SuppressionError(f"suppression {entry['id']}: invalid predicate")
        try:
            expiry = datetime.strptime(entry["expires"], "%Y-%m-%d").date()
        except ValueError as exc:
            raise SuppressionError(
                f"suppression {entry['id']}: expires must be ISO-8601") from exc
        (expired if expiry < today else active).append(entry)
    return active, expired


def suppressed_by(hit, suppressions):
    """Return the identifier of the first suppression covering a hit."""
    for entry in suppressions:
        scope = entry["rule_ids"]
        if scope != "*" and hit["rule"]["id"] not in scope:
            continue
        if all(test_predicate(event, entry["predicate"]) for event in hit["events"]):
            return entry["id"]
    return ""


def _evidence(event):
    record = {}
    for name in EVIDENCE_FIELDS:
        value = field(event, name)
        if value not in ("", 0):
            record[name] = value
    return record


def _uid(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def _attacks(rule):
    tactics = [{"uid": uid, "name": TACTIC_NAMES[uid]}
               for uid in sorted(rule["attack"]["tactics"],
                                 key=lambda t: TACTIC_ORDER[t])]
    return [{"tactics": tactics,
             "technique": {"uid": technique,
                           "name": TECHNIQUES.get(technique, technique)},
             "version": ATTACK_VERSION}
            for technique in rule["attack"]["techniques"]]


def finding(hit, assets, run_uid):
    """Build one OCSF Detection Finding from one rule hit."""
    rule, events = hit["rule"], hit["events"]
    first, last = events[0], events[-1]
    host = str(field(last, "host.name"))
    context = asset_context(assets, host)
    score = risk_score(rule, context)
    severity_id = SEVERITY_ID[rule["severity"]]
    uid = _uid(rule["id"], hit["key"], first["time"])
    entity = {
        "host": host,
        "user": str(field(last, "actor.user") or field(last, "target.user")),
        "src_ip": str(field(last, "src_ip")),
    }
    record = {
        "activity_id": 1, "activity_name": "Create",
        "category_uid": 2, "category_name": "Findings",
        "class_uid": 2004, "class_name": "Detection Finding",
        "type_uid": 200401, "type_name": "Detection Finding: Create",
        "time": last["time"], "timezone_offset": 0,
        "severity_id": severity_id, "severity": rule["severity"].capitalize(),
        "status_id": 1, "status": "New",
        "confidence_id": CONFIDENCE_ID[rule["confidence"]],
        "confidence": rule["confidence"].capitalize(),
        "risk_score": score,
        "count": len(events),
        "is_alert": severity_id >= 4,
        "message": f"{rule['title']} on {host or 'unknown host'}",
        "metadata": {
            "product": PRODUCT, "version": OCSF_VERSION,
            "uid": uid, "correlation_uid": run_uid,
            "profiles": ["host", "security_control"],
            "logged_time": last["time"],
            "event_code": rule["id"],
        },
        "finding_info": {
            "uid": uid, "title": rule["title"], "desc": rule["description"],
            "created_time": last["time"],
            "first_seen_time": first["time"], "last_seen_time": last["time"],
            "types": [rule["type"]],
            "analytic": {"type_id": 1, "type": "Rule", "name": rule["title"],
                         "uid": rule["uuid"], "version": rule["status"]},
            "related_events": [
                {"uid": f'{event["source"]}:{event["line"]}',
                 "type": event["class_name"], "time": event["time"]}
                for event in events[:MAX_EVIDENCE]],
            "src_url": rule["references"][0] if rule["references"] else "",
        },
        "attacks": _attacks(rule),
        "device": {
            "hostname": host, "type_id": 0,
            "risk_level": context["criticality"],
            "risk_level_id": DEVICE_RISK_ID.get(context["criticality"], 2),
            "owner": {"name": context["owner"]},
            "zone": context["exposure"],
            "env": context["environment"],
        },
        "actor": {"user": {"name": entity["user"]}},
        "src_endpoint": {"ip": entity["src_ip"]},
        "dst_endpoint": {"ip": str(field(last, "dst_ip")),
                         "port": int(field(last, "dst_port") or 0)},
        "evidences": [{"data": _evidence(event)} for event in events[:MAX_EVIDENCE]],
        "unmapped": {
            "rule_id": rule["id"], "rule_type": rule["type"],
            "detail": hit["detail"], "group_key": list(hit["key"]),
            "entity": entity,
            "business_service": context["business_service"],
            "triage": rule["response"]["triage"],
            "runbook": rule["response"].get("runbook", ""),
            "automation": rule["response"].get("automation", "notify_only"),
            "false_positives": rule["false_positives"],
            "sources": sorted({event["source"] for event in events}),
            "first_seen": _iso(first["time"]), "last_seen": _iso(last["time"]),
        },
    }
    return record


def build_findings(hits, assets, suppressions, run_uid):
    """Score every hit, apply suppressions and return findings plus audit."""
    findings, suppressed = [], []
    for hit in hits:
        reason = suppressed_by(hit, suppressions)
        record = finding(hit, assets, run_uid)
        if reason:
            record["status_id"], record["status"] = 3, "Suppressed"
            record["unmapped"]["suppression_id"] = reason
            suppressed.append(record)
        else:
            findings.append(record)
    findings.sort(key=lambda f: (-f["risk_score"], f["time"],
                                 f["unmapped"]["rule_id"]))
    return findings, suppressed


def build_incidents(findings, window_seconds=7200):
    """Group findings into incidents by primary entity.

    The primary entity is the external source address when present, otherwise
    the affected host: that is the pivot an analyst actually works from. Risk is
    the highest finding risk plus five points per additional ATT&CK tactic,
    because breadth across the kill chain is itself evidence.
    """
    buckets = {}
    for record in findings:
        entity = record["unmapped"]["entity"]
        key = entity["src_ip"] or entity["host"] or "unknown"
        buckets.setdefault(key, []).append(record)
    incidents = []
    for key in sorted(buckets):
        group = sorted(buckets[key], key=lambda f: f["time"])
        chains, current = [], [group[0]]
        for record in group[1:]:
            if record["time"] - current[-1]["time"] <= window_seconds * 1000:
                current.append(record)
            else:
                chains.append(current)
                current = [record]
        chains.append(current)
        for index, chain in enumerate(chains, 1):
            tactics = {}
            techniques = set()
            for record in chain:
                for attack in record["attacks"]:
                    for tactic in attack["tactics"]:
                        tactics[tactic["uid"]] = tactic["name"]
                    techniques.add(attack["technique"]["uid"])
            ordered = sorted(tactics, key=lambda uid: TACTIC_ORDER[uid])
            peak = max(record["risk_score"] for record in chain)
            risk = int(min(100, peak + 5 * (len(ordered) - 1)))
            incidents.append({
                "incident_id": f"INC-{_uid(key, index, chain[0]['time'])[:8]}",
                "entity": key,
                "hosts": sorted({record["device"]["hostname"]
                                 for record in chain if record["device"]["hostname"]}),
                "users": sorted({record["actor"]["user"]["name"]
                                 for record in chain
                                 if record["actor"]["user"]["name"]}),
                "risk_score": risk, "peak_finding_risk": peak,
                "finding_count": len(chain),
                "first_seen": _iso(chain[0]["time"]),
                "last_seen": _iso(chain[-1]["time"]),
                "kill_chain": [{"uid": uid, "name": tactics[uid]} for uid in ordered],
                "techniques": sorted(techniques),
                "severity": max((record["severity"] for record in chain),
                                key=lambda s: SEVERITY_ID[s.lower()]),
                "runbooks": sorted({record["unmapped"]["runbook"]
                                    for record in chain
                                    if record["unmapped"]["runbook"]}),
                "automations": sorted({record["unmapped"]["automation"]
                                       for record in chain}),
                "timeline": [{"ts": record["unmapped"]["last_seen"],
                              "rule_id": record["unmapped"]["rule_id"],
                              "title": record["finding_info"]["title"],
                              "risk_score": record["risk_score"],
                              "finding_uid": record["finding_info"]["uid"]}
                             for record in chain],
            })
    incidents.sort(key=lambda i: (-i["risk_score"], i["first_seen"],
                                  i["incident_id"]))
    return incidents


def ndjson(records):
    return "".join(json.dumps(record, ensure_ascii=False,
                              sort_keys=True) + "\n" for record in records)
