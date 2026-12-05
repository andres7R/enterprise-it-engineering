# PQC Readiness Auditor

**Project 004 · v1.0.0 · Andrés Ramírez**

[Español](README.es.md) · [Architecture](docs/architecture.md) · [Portfolio](../../README.md)

Cryptographic inventory and post-quantum migration planning. Discovers
algorithms from X.509 certificates, live TLS endpoints, SSH policy and source
code; classifies each against **NIST IR 8547** (final, 27 October 2026);
quantifies harvest-now-decrypt-later exposure with **Mosca's inequality**;
emits a **CycloneDX 1.6 CBOM**; and schedules migration waves against the
published deadlines rather than invented quarters.

X.509 parsing is a minimal DER reader with no third-party dependency, because
the hosts that most need auditing are the ones where installing a package is a
change request.

## Quick start

Python 3.10+, no third-party dependencies.

```bash
python pqc_audit.py deadlines
python pqc_audit.py classify --algorithm RSA --size 2048
python pqc_audit.py audit \
    --certs 'examples/certs/*.pem' \
    --ssh-config examples/ssh/sshd_config \
    --ssh-config examples/ssh/ssh_config \
    --source examples/source \
    --policy examples/policy.json \
    --output reports --today 2026-12-05

# Live TLS probing is opt-in and refuses to run without an authorization flag
python pqc_audit.py scan-tls --target internal.lab.example:443 \
    --authorized --output reports
python pqc_audit.py audit --tls-results reports/tls-endpoints.json ...

python -m unittest discover -s tests -v
```

Expected demonstration: 19 cryptographic assets inventoried from 6
certificates, 13 SSH policy directives and 12 source references; 6
quantum-vulnerable assets; 3 findings exploitable today; 1 hybrid-capable SSH
policy credited; and a 4.43-year harvest-now-decrypt-later exposure against a
ten-year data retention obligation.

## The dates that drive it

| Date | Requirement | Source |
|---|---|---|
| 2026-09-21 | FIPS 140-2 validations moved to the CMVP historical list | NIST CMVP |
| 2026-12-31 | EU Member States should have begun the transition | European Commission roadmap |
| 2027-01-01 | New national security acquisitions must support PQC | NSA CNSA 2.0 |
| 2030-12-31 | Quantum-vulnerable public-key cryptography deprecated | NIST IR 8547 |
| 2031-12-31 | Post-quantum signatures on high-impact federal systems | IR 8547, EO 14412, OMB M-26-15 |
| 2033-12-31 | CNSA 2.0 exclusive for operating systems and cloud | NSA CNSA 2.0 |
| 2035-12-31 | Quantum-vulnerable public-key cryptography disallowed | NIST IR 8547, NSM-10 |

None of these are predictions about quantum computing. They are a schedule that
already governs procurement and audit.

## What it produces

| Artefact | Contents |
|---|---|
| `pqc-readiness.md` | the assessment, with every date attributed to its source |
| `cbom.cdx.json` | CycloneDX 1.6 CBOM: algorithm, certificate and protocol assets with dependencies |
| `inventory.json` | every discovered asset with its two-axis classification |
| `migration-waves.json` | findings grouped by the deadline that governs them |
| `findings.csv` | formula-injection safe, for the asset owners |
| `metrics.prom` | Prometheus textfile metrics, because agility is a trend |

Exit codes: 0 clean, 1 input error, 2 quantum-vulnerable assets found, 3
findings exploitable today.

## Integrations

Elasticsearch for the inventory time series, Slack for readiness status, Jira
for one issue per migration wave, and a Prometheus textfile for the node
exporter. Dry run by default, secrets as `${env:NAME}` references.

## Limitations

Discovery is evidence of what is configured and referenced, not proof of what
executes: a source match means a primitive appears, and reachability needs
confirmation. TLS probing records one negotiated connection from one client,
not the server's full supported set. Hardware modules, firmware, embedded
devices and third-party services are out of scope unless they expose a TLS
endpoint, which is usually where the hardest migration sits. The ML-KEM and
ML-DSA object identifiers should be verified against the current registry
before use in a conformance claim, and every cited date should be checked
against its source document before a programme commits to it.
[Security policy](../../SECURITY.md) · [MIT license](../../LICENSE).
