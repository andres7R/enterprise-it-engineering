# Canonical field contract and OCSF mapping

Maintainer: Andrés Ramírez.

Detections are written against the canonical contract below. Sources map into
it; findings map out of it into OCSF. Keeping one contract in the middle is
what lets a rule survive a change of log source.

## Canonical event

| Field | Meaning |
|---|---|
| `time` | epoch milliseconds, integer |
| `ts` | ISO-8601 UTC, derived from `time` |
| `class_uid`, `class_name` | OCSF event class |
| `activity_name` | normalized activity label |
| `source` | logical source name |
| `outcome` | success, failure, blocked, allowed, unknown |
| `host.name` | observing or affected asset |
| `actor.user`, `target.user` | subject and object accounts |
| `src_ip`, `dst_ip`, `dst_port`, `proto` | network endpoints |
| `process.name`, `process.cmdline` | process context |
| `file.path` | file touched by the activity |
| `http.method`, `http.path`, `http.status`, `http.user_agent` | web context |
| `bytes_out` | egress volume |
| `event_code` | native source identifier |
| `message`, `raw`, `line` | summary, original line, offset |

Field paths are flat and dotted. `rules_lib.field` resolves both flat keys and
nested dictionaries so fixtures stay readable.

## Event classes used

| class_uid | OCSF class | Produced by |
|---|---|---|
| 1001 | File System Activity | reserved for file telemetry |
| 1007 | Process Activity | sudo, systemd, crontab, Windows 4688 |
| 3001 | Account Change | useradd, usermod, 4720, 4732, 1102 |
| 3002 | Authentication | sshd, 4624, 4625, 4648, 4672 |
| 4001 | Network Activity | firewall sessions |
| 4002 | HTTP Activity | web access logs |

This is a documented subset. Only the attributes the detections consume are
populated; the lab does not claim full OCSF conformance for input events.

## Findings

Findings are emitted as **Detection Finding, class_uid 2004**, category_uid 2,
activity_id 1 (Create). `type_uid` is computed as `class_uid * 100 +
activity_id` = 200401, as the schema requires. `metadata.version` is the OCSF
schema version the finding targets.

| OCSF attribute | Source |
|---|---|
| `finding_info.uid` | deterministic digest of rule, group key, first event |
| `finding_info.analytic` | rule identity, type Rule, version = rule status |
| `severity_id` | rule severity, 1 informational to 5 critical |
| `confidence_id` | rule confidence, 1 low to 3 high |
| `is_alert` | true when `severity_id >= 4` |
| `risk_score` | computed, documented in `docs/architecture.md` |
| `attacks[]` | tactics and techniques with ATT&CK version |
| `device` | asset context: hostname, criticality, zone, owner |
| `evidences[]` | up to five source events, redacted to contract fields |
| `status_id` | 1 New, 3 Suppressed |
| `unmapped` | lab-specific context: rule id, triage, runbook, automation |

Lab-specific context deliberately lives under `unmapped` rather than being
forced into a standard attribute with a different meaning. Mapping local
concepts onto standard fields because they are nearby is how schemas stop being
interoperable.

## ATT&CK version

The pack targets **ATT&CK Enterprise v19** (28 April 2026), which retired the
Defense Evasion tactic and split it into **Stealth (TA0005)**, which inherited
the identifier, and **Defense Impairment (TA0112)**. The T1562 family was
retired in the same release. `rules_lib.REVOKED` rejects retired identifiers at
load time, and rules that previously used them keep the old identifier under
`attack.revoked` for traceability.
