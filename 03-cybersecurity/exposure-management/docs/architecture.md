# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
  S[Scanner export CSV] --> N[Ingest and validate]
  B[CycloneDX SBOM] --> N
  N --> E[Enrichment]
  K[(CISA KEV cache)] --> E
  P[(EPSS cache)] --> E
  V[(NVD cache)] --> E
  O[(OSV cache)] --> E
  A[(Asset inventory)] --> E
  E --> C[CVSS recomputed with<br/>environmental requirements]
  C --> D[SSVC decision]
  D --> X[Exception register]
  X --> R[Backlog with due dates]
  R --> W[Remediation waves]
  W --> Y[Ansible playbooks · tickets]
  R --> Z[VEX · CSV · metrics · burndown]
  R --> T[Elastic · Slack · Teams · Jira · ServiceNow]
```

## Why not CVSS alone

A scanner reports a base score computed for a generic environment with no
knowledge of exploitation. Three things change the answer, and none of them are
in that number: whether anyone is exploiting the flaw, whether exploitation can
be automated, and what the affected asset is for. CISA formalized this for US
federal agencies in BOD 26-04 by replacing CVSS-threshold timelines with SSVC;
the same reasoning applies to any estate with more findings than hands.

Four signals, in the order they change the decision:

1. **CISA KEV** — observed exploitation. Binary, authoritative, and the
   catalogue's own due date overrides any locally computed SLA.
2. **EPSS** — probability of exploitation in the next thirty days. A high score
   is evidence of likelihood, not of activity, and the model version is stored
   with every value so an old assessment can be explained.
3. **CVSS environmental** — the base vector recomputed with the asset's own
   confidentiality, integrity and availability requirements, plus exploit
   maturity. The nomenclature (CVSS-B, BT, BE, BTE) is reported so two scores
   are never compared across different metric groups.
4. **Asset context** — criticality and exposure, which become the SSVC mission
   and well-being decision point.

## Determinism

Feeds are cached and read from cache by default; the clock is a parameter. The
same inputs produce the same backlog, the same due dates and the same waves.
This is not a convenience: a remediation deadline that cannot be reproduced
six months later cannot be defended in an audit.

Degradation is explicit. A missing feed does not stop an assessment; it is
recorded in the run summary and in the plan's provenance table, and
`--require-feeds` turns it into a failure when the caller needs the stronger
guarantee.

## Scheduling

Waves group by patch group and maintenance window first, urgency second,
because remediation happens inside someone else's change window. Each wave
inherits the earliest due date among its members, so a slipped wave is visibly
late rather than quietly rescheduled. Host counts per wave are capped and
playbooks run `serial: 1` with reboots opt-in.

## Exceptions

Every exception carries a CVE, a host scope, a reason, an approver, an expiry
and a compensating control. Expired exceptions are not applied, the findings
they covered return to the backlog, and the lapse is printed. In VEX output an
accepted risk is `exploitable` with a `will_not_fix` response, never
`not_affected`: recording accepted risk as unaffected misleads every
downstream consumer.

## Limitations

Scanner output is taken as given: this platform prioritizes findings, it does
not verify them. CVSS v4.0 vectors are parsed, validated and carried, but not
scored, because v4.0 base scoring requires FIRST's MacroVector lookup table,
which is theirs to distribute; supply it with `load_v40_table()` to enable
scoring. EPSS covers published CVEs only, so an absent score is counted and
reported rather than treated as low. The SSVC tree is this lab's documented
policy, not a reproduction of CISA's, and an organization adopting SSVC should
publish and load its own. Due dates are computed, not negotiated.
