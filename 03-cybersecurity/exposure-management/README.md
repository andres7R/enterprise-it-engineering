# Exposure Management

**Project 003 · v1.0.0 · Andrés Ramírez**

[Español](README.es.md) · [Architecture](docs/architecture.md) · [Prioritization policy](docs/prioritization.md) · [Portfolio](../../README.md)

Risk-based vulnerability prioritization that answers one question per finding:
what should be done, by when, and why. CVSS v3.1 is recomputed with each
asset's own security requirements, enriched with **CISA KEV**, **EPSS** and
**NVD 2.0**, decided with **SSVC** in the direction CISA took federal agencies
with **BOD 26-04**, then scheduled into remediation waves with generated
Ansible playbooks, tickets and a **CycloneDX 1.6 VEX** statement.

Synthetic fixtures only. CVE identifiers in the examples are placeholders in
the `CVE-2026-9xxxx` range: they are syntactically valid and deliberately do
not correspond to real vulnerabilities, because attaching invented exploitation
data to a real CVE would be misinformation.

## Quick start

Python 3.10+, no third-party dependencies.

```bash
# Score one vulnerability, with context
python exposure_management.py score \
    --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --criticality critical --exposure internet --kev

# Inspect the bundled feed cache
python exposure_management.py feeds --cache examples/feed-cache --status

# Full assessment against the synthetic estate
python exposure_management.py assess \
    --scanner examples/scanner-export.csv \
    --sbom examples/sbom.cdx.json --sbom-asset billing-api \
    --assets examples/assets.json \
    --exceptions examples/exceptions.json \
    --cache examples/feed-cache \
    --output reports --today 2026-12-05

python -m unittest discover -s tests -v
```

Expected demonstration: 18 vulnerability instances across 10 assets, 6 to act
on now, 9 overdue, 5 in CISA KEV, 47.1% SLA compliance, 4 remediation waves,
1 critical finding correctly deprioritized and 2 moderate findings correctly
escalated.

## Refreshing feeds

```bash
python exposure_management.py feeds --cache cache --refresh \
    --scanner examples/scanner-export.csv --nvd-api-key "$NVD_API_KEY"
```

Feeds are fetched only with `--refresh`, cached on disk, and read from cache by
every assessment. NVD's published rate limit is respected (six seconds between
anonymous requests, under a second with a key). A feed that cannot be reached
degrades the assessment and is recorded in the plan's provenance table rather
than failing the run; `--require-feeds` inverts that when the caller needs the
stronger guarantee.

## What it produces

| Artefact | Contents |
|---|---|
| `remediation-plan.md` | the plan a change board can act on |
| `findings.json` / `findings.csv` | the full backlog, formula-injection safe |
| `metrics.json` | outcomes, SLA compliance, aging, KEV and EPSS coverage |
| `waves.json` + `playbooks/*.yml` | scheduled work and a draft Ansible playbook per wave |
| `vex.cdx.json` | CycloneDX 1.6 VEX with analysis state and justification |
| `burndown.json` | projected open count if everything closes on its due date |
| `jira-payloads.json` | ticket payloads, one per wave |

Exit codes: 0 clean, 1 input or delivery error, 2 items require action now,
3 items are overdue.

## Integrations

Elasticsearch for dashboards, Slack and Microsoft Teams for status, Jira and
ServiceNow for the change record. Dry run by default, secrets as `${env:NAME}`
references resolved at send time, authorization headers redacted from logs, and
an outcome threshold per target so the channel does not get muted in week two.

## Why not CVSS alone

Every run reports how often severity and priority disagree: high-CVSS findings
that can wait because nothing is exploiting them and the asset is isolated, and
moderate-CVSS findings that cannot wait because they are being exploited
against an exposed system. Both numbers are printed whichever way they fall.
If either were permanently zero, this platform would be adding nothing.

## Limitations

Scanner output is taken as given: this prioritizes findings, it does not verify
them, and a false positive in is a false positive out. CVSS v4.0 vectors are
parsed, validated, carried and used for the SSVC decision, but not scored:
v4.0 base scoring requires FIRST's MacroVector lookup table, which is theirs to
distribute, and `load_v40_table()` accepts it. EPSS covers published CVEs only,
so a missing score is counted and reported, never treated as low. The SSVC tree
is this lab's documented policy and should be replaced with the organization's
own published tree. Generated playbooks are drafts: host selection, pinned
versions and reboot policy need a human decision. Due dates are an input to
change management, not an approval. [Security policy](../../SECURITY.md) · [MIT license](../../LICENSE).
