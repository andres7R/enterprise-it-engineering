# Threat Detection Lab

**Project 002 · v1.0.0 · Andrés Ramírez**

[Español](README.es.md) · [Architecture](docs/architecture.md) · [Field contract](docs/ocsf-mapping.md) · [Workflow](docs/detection-engineering.md) · [Integrations](docs/integrations.md) · [Portfolio](../../README.md)

Detection-as-code engine: multi-source telemetry normalized to one canonical
contract, sixteen rules that each carry their own positive and negative
fixtures, deterministic risk scoring against asset context, incident
correlation along the ATT&CK kill chain, and delivery to the SIEM, chat and the
ticket queue. Standards targeted: **OCSF 1.9** findings (Detection Finding,
class_uid 2004), **Sigma 2.0** correlations, **ATT&CK Enterprise v19**.

Synthetic telemetry only, generated from scratch with RFC 5737 documentation
addresses and fictitious organizations. No live connections, credentials or
production data.

## Quick start

Python 3.10+, no third-party dependencies.

```bash
python detection_engine.py validate                 # schema and metadata
python detection_engine.py test                     # every rule against its fixtures
python detection_engine.py run \
    --linux-auth examples/auth.log \
    --web-access examples/access.log \
    --windows-security examples/windows-security.jsonl \
    --firewall examples/firewall.jsonl \
    --assets examples/assets.json \
    --suppressions examples/suppressions.json \
    --output reports
python detection_engine.py export --format all --output build
python -m unittest discover -s tests -v
```

Expected demonstration: 131 events normalized, 16 rules evaluated, 25 findings,
6 incidents, peak incident risk 100, 2 findings suppressed by an authorized
assessment entry, and 1 expired suppression reported rather than applied.

## What the sample dataset contains

A full intrusion, authored to exercise every rule type: perimeter scan, web
traversal and injection probing, a web shell upload, SSH brute force ending in a
successful logon, a Windows password spray, privileged access from an unseen
network, sudo probing, a read of `/etc/shadow`, account creation and promotion
to a privileged group, cron persistence, audit services stopped, the Windows
event log cleared, and a large outbound transfer. The engine reconstructs it as
incidents with an ordered kill chain, not as twenty-five unrelated alerts.

## Rule pack

| Type | Rules | Detects |
|---|---|---|
| `match` | DET-0006, 0008, 0009, 0010, 0012, 0014 | single-event evidence |
| `threshold` count | DET-0001, 0003, 0007, 0013 | repetition in a window |
| `threshold` distinct | DET-0004, 0011 | spread across accounts or ports |
| `threshold` sum | DET-0015 | accumulated egress volume |
| `sequence` | DET-0002, 0005 | ordered stages within a window |
| `first_seen` | DET-0016 | a value new to the entity |

Every rule carries severity and confidence as separate fields, an ATT&CK
mapping, a triage note, a mapped runbook, known false positives, and fixtures.
A rule without at least one true positive and one true negative fixture fails
to load: that refusal is the whole point of the pack.

## Integrations

Elasticsearch and OpenSearch (`_bulk`), Splunk HEC, Microsoft Sentinel Logs
Ingestion, Slack, Microsoft Teams, Jira Cloud, ServiceNow Security Incident
Response, and generic webhooks. Delivery is dry run by default, secrets are
`${env:NAME}` references resolved at send time, authorization headers are
redacted in logs, and every target has its own severity floor. See
[docs/integrations.md](docs/integrations.md).

Platform content is generated rather than hand-maintained: Sigma 2.0 base and
correlation rules, Sentinel/Defender KQL, Splunk SPL, and an ATT&CK Navigator
layer. Where a rule cannot be translated faithfully — `sum` aggregation and
`first_seen` baselines have no Sigma equivalent — the export manifest records
the gap instead of shipping a lossy rule.

## Deployment

`automation/` holds a hardened systemd service and timer, a cron variant, and an
Ansible playbook that installs the engine on a collector, wires the timer, and
verifies the rule pack on the target before finishing.

## Results and exit codes

`findings.ocsf.ndjson`, `suppressed.ocsf.ndjson`, `findings.csv` with
spreadsheet formula prefixes neutralized, `incidents.json`, `run-summary.json`,
`soc-report.md`, `attack-coverage.md`, `attack-navigator-layer.json`, and
`delivery-log.json`. Existing reports are never overwritten without
`--overwrite`. Exit codes: 0 clean, 1 input or delivery error, 2 findings above
the risk threshold.

## Limitations

Ready for triage is not a verdict. Baselines are dataset-relative, so a short
input window makes everything look new. There is no threat intelligence,
geolocation or identity enrichment. Sequence detection reports the first
qualifying chain per entity. The OCSF mapping is a documented subset, not full
schema conformance. Coverage reports print uncovered tactics on every run
because an uncovered tactic is a backlog item, not silence to be discovered
during an incident. Never point this at production logs without the asset
owner's authorization. [Security policy](../../SECURITY.md) · [MIT license](../../LICENSE).
