# Governance, Risk & Compliance

Maintainer: Andrés Ramírez.

All projects below are planned. The governance artefacts that the implemented
security projects produce are already here, which is the part of GRC that is
usually missing: evidence an engineer can generate rather than a spreadsheet
someone maintains.

- [ ] Cyber Risk Management Platform
- [ ] ISO 27001 ISMS Toolkit
- [ ] NIST & CIS Compliance Dashboard
- [ ] IT Audit Framework

## Governance artefacts already produced

| Artefact | Produced by |
|---|---|
| [Control mapping](../docs/COMPLIANCE-MAPPING.md) to NIST CSF 2.0, ISO/IEC 27001:2022 Annex A, CIS Controls v8.1, NIS2 Article 21 and AI governance frameworks | this repository |
| [Threat model](../docs/THREAT-MODEL.md) of the portfolio itself, STRIDE, with accepted risks named | this repository |
| [Architecture decision records](../docs/adr/README.md) | this repository |
| Risk acceptance register with approver, expiry and compensating control | [Exposure Management](../03-cybersecurity/exposure-management/README.md) |
| Detection suppression register with approver and expiry, where lapsed entries are reported rather than applied | [Threat Detection Lab](../03-cybersecurity/threat-detection-lab/README.md) |
| Machine-readable exploitability statements (CycloneDX VEX) and cryptographic inventory (CBOM) | [Exposure Management](../03-cybersecurity/exposure-management/README.md), [PQC Readiness Auditor](../03-cybersecurity/pqc-readiness-auditor/README.md) |
| Service levels derived from a documented SSVC policy rather than a CVSS threshold | [Exposure Management](../03-cybersecurity/exposure-management/README.md) |
| Incident response runbooks with evidence retention and closure criteria | [Threat Detection Lab](../03-cybersecurity/threat-detection-lab/docs/runbooks) |

The control mapping says what evidence each project *produces*, not that a
control is *satisfied*: satisfying a control needs an organization, a scope
statement, an operating record and an auditor.

[Portfolio](../README.md) · [Roadmap](../docs/ROADMAP.md)
