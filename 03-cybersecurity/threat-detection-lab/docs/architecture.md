# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
  A[Linux auth syslog] --> N[Normalizers]
  B[Web access CLF] --> N
  C[Windows Security JSON] --> N
  D[Firewall sessions JSON] --> N
  N -->|canonical events| E[Rule engine]
  R[(Rule pack JSON<br/>+ fixtures)] --> E
  E -->|hits| S[Scoring]
  I[(Asset inventory)] --> S
  S --> P[Suppression register]
  P --> F[OCSF Detection Findings]
  F --> X[Incident correlation]
  X --> Y[Reports: NDJSON, CSV, Markdown, Navigator layer]
  X --> Z[Delivery: SIEM, chat, tickets]
  R --> G[Sigma 2.0 / KQL / SPL export]
```

## Boundaries

Everything up to and including incident correlation is pure: no clock, no
network, no filesystem writes outside the output directory. The same inputs
always produce the same findings, which is the property that makes the pack
testable in CI and auditable afterwards. Only the delivery stage performs I/O
to third parties, only when `--send` is passed, and never during tests.

## The field contract

Rules are authored against one flat canonical event, not against vendor field
names. Adding a telemetry source means writing a normalizer, not rewriting
sixteen rules. The contract is documented in `docs/ocsf-mapping.md` and
enforced by `normalizers._event`, which rejects any field outside it: a typo in
a normalizer fails loudly instead of silently producing an event that no rule
can match.

## Rule types

| Type | Question it answers | Sigma equivalent |
|---|---|---|
| `match` | is one event sufficient evidence | base rule |
| `threshold` count | does this repeat | `event_count` |
| `threshold` distinct | does this spread | `value_count` |
| `threshold` sum | does this accumulate | none |
| `sequence` | does this happen in order | `temporal_ordered` |
| `first_seen` | is this new for the entity | none |

Threshold windows are non-overlapping: a qualifying window produces one finding
and the scan resumes after it. A burst of two hundred failures is one finding
with a count of two hundred, not two hundred alerts.

## Scoring

```
risk = severity_base x confidence x asset_criticality x exposure   (capped 100)

severity_base   informational 10 · low 25 · medium 50 · high 75 · critical 90
confidence      low 0.70 · medium 0.85 · high 1.00
criticality     low 0.85 · medium 1.00 · high 1.15 · critical 1.30
exposure        internal 1.00 · partner 1.05 · dmz 1.10 · internet 1.20
```

Severity and confidence are separate fields on purpose. Severity describes how
bad the behaviour would be if real; confidence describes how much the logic is
trusted. Collapsing them into one level, as a single Sigma `level` field does,
is what produces queues full of high-severity guesses.

Incident risk is the highest finding risk plus five points for each additional
ATT&CK tactic in the chain, capped at 100. Breadth across the kill chain is
itself evidence: four tactics from one source address is a different problem
from four alerts of the same kind.

## Suppression as a control, not a mute button

Every suppression carries a reason, an approver and an expiry. Expired entries
are not applied, and they are reported in the run summary and the SOC report.
An exception that outlived its approval is a control failure that should be
visible, which is the opposite of how tuning usually decays.

## Determinism

Events are ordered by `(time, source, line)`. Group keys are sorted. Finding
identifiers are a SHA-256 digest of rule, group key and first timestamp, so the
same activity produces the same identifier on every run and downstream systems
can deduplicate. `sigma_export.derive_uuid` uses SHA-256 rather than Python's
`hash()`, which is salted per process and would make generated artefacts differ
between runs.

## Limitations

Baselines are dataset-relative: `first_seen` learns from the start of the input
window, so a short window makes everything look new. There is no enrichment
from threat intelligence, geolocation or identity context. Sequence detection
reports the first qualifying chain per entity, not every permutation. The OCSF
mapping is a documented subset, not full schema conformance. Findings are
analyst input, never a verdict.
