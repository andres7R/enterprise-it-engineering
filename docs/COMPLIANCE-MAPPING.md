# Control mapping

Maintainer: Andrés Ramírez.

Where each implemented project contributes evidence against common control
frameworks. This is a professional mapping for a laboratory portfolio, offered
so the work can be read by a GRC audience. **It is not a certification, an
audit opinion, or a claim of compliance for any organization**, and control
identifiers should be verified against the current published framework before
being used in an assessment.

## NIST Cybersecurity Framework 2.0

| Function and category | Project contribution |
|---|---|
| GV.SC — Cybersecurity supply chain risk management | AI Agent Security Auditor: unpinned packages, unapproved scopes, repository-sourced code, shadow servers. Repository: CycloneDX SBOM, dependency review, Dependabot |
| ID.AM — Asset management | Exposure Management: asset inventory with criticality, exposure and ownership; unregistered assets reported as an inventory defect. PQC Auditor: cryptographic asset inventory as a CBOM |
| ID.RA — Risk assessment | Exposure Management: threat-informed prioritization combining CVSS environmental, EPSS, KEV and SSVC, with service levels derived from the decision |
| PR.AA — Identity management, authentication and access control | AI Agent Security Auditor: missing authentication, cleartext transport, token passthrough, wildcard environment inheritance |
| PR.DS — Data security | PQC Auditor: harvest-now-decrypt-later exposure through Mosca's inequality; broken and quantum-vulnerable algorithm inventory. Repository: secret detection before publication |
| PR.PS — Platform security | Threat Detection Lab: hardened systemd units and Ansible deployment. Exposure Management: remediation waves and generated patch playbooks |
| DE.AE — Adverse event analysis | Threat Detection Lab: incident correlation along the ATT&CK kill chain with evidence and risk scoring |
| DE.CM — Continuous monitoring | Threat Detection Lab: scheduled detection cycles with ATT&CK coverage reporting, including declared gaps |
| RS.MA / RS.AN — Incident management and analysis | Threat Detection Lab: seven incident response runbooks mapped to rules, with ticket and chat delivery |

## ISO/IEC 27001:2022 Annex A

| Control | Project contribution |
|---|---|
| A.5.7 Threat intelligence | Exposure Management: KEV and EPSS ingestion with provenance and model dating |
| A.5.23 Information security for use of cloud services | Cloud Migration Toolkit: quota, network and placement assessment before migration |
| A.5.30 ICT readiness for business continuity | Threat Detection Lab runbooks: containment decisions separated from availability decisions |
| A.8.8 Management of technical vulnerabilities | Exposure Management: the whole project, including service levels, exceptions and metrics |
| A.8.9 Configuration management | AI Agent Security Auditor: configuration review with an approved inventory. PQC Auditor: SSH and TLS policy review |
| A.8.12 Data leakage prevention | Threat Detection Lab: egress volume detection. Repository: secret scanning with fingerprinted findings |
| A.8.15 Logging | Threat Detection Lab: normalized multi-source logging contract. AI Agent Security Auditor: MCP08 missing tool-call telemetry |
| A.8.16 Monitoring activities | Threat Detection Lab: detection rules with severity and confidence separated, plus suppression governance |
| A.8.24 Use of cryptography | PQC Auditor: inventory, classification against NIST IR 8547, migration waves against published deadlines |
| A.8.25 / A.8.28 Secure development life cycle and secure coding | Repository: CodeQL, conformance validation, pre-commit, detection-as-code fixtures as a release gate |
| A.8.32 Change management | Exposure Management: waves aligned to patch groups and maintenance windows; playbooks explicitly drafts pending approval |

## CIS Controls v8.1

| Control | Project contribution |
|---|---|
| CIS 1, CIS 2 — Enterprise and software asset inventory | Exposure Management asset inventory; SBOM; CBOM |
| CIS 3 — Data protection | PQC Auditor crypto inventory; secret scanning |
| CIS 4 — Secure configuration | AI Agent Security Auditor; PQC Auditor SSH and TLS policy checks |
| CIS 5, CIS 6 — Account and access management | Detection rules DET-0003 to DET-0007, DET-0016; MCP07 checks |
| CIS 7 — Continuous vulnerability management | Exposure Management end to end |
| CIS 8 — Audit log management | Detection Lab logging contract; MCP08 telemetry check; DET-0009 and DET-0010 for log tampering |
| CIS 13 — Network monitoring and defence | Detection Lab firewall and web telemetry rules |
| CIS 16 — Application software security | Detection Lab web exploitation rules; AI Agent Security Auditor SARIF gate in CI |
| CIS 17 — Incident response management | Seven runbooks with evidence retention and closure criteria |

## EU NIS2 Directive, Article 21 measures

| Measure | Project contribution |
|---|---|
| 21(2)(a) risk analysis and information system security policies | Exposure Management risk-based prioritization and documented policy |
| 21(2)(b) incident handling | Detection Lab incident correlation and runbooks |
| 21(2)(e) security in acquisition, development and maintenance, including vulnerability handling and disclosure | Exposure Management; the repository's own SECURITY.md disclosure route |
| 21(2)(f) policies to assess the effectiveness of risk-management measures | ATT&CK coverage reporting with declared gaps; detection fixtures; SLA compliance metrics |
| 21(2)(h) policies on the use of cryptography and encryption | PQC Auditor; the implementing regulation for digital infrastructure requires a cryptography policy covering algorithms, strength and crypto-agility, which is what the CBOM and migration plan produce evidence for |
| 21(2)(i) asset management and access control | Asset inventories in Exposure Management and the PQC CBOM |

Reporting obligations under Article 23 are procedural and out of scope for a
laboratory; the Detection Lab runbooks note where a regulatory timeline would
take precedence over a technical decision.

## Artificial intelligence governance

| Framework | Project contribution |
|---|---|
| NIST AI Risk Management Framework — MAP, MEASURE, MANAGE | AI Agent Security Auditor: an inventory of agent tool surfaces (MAP), a published posture score with severity weighting (MEASURE), and remediation with a CI gate (MANAGE) |
| ISO/IEC 42001 — AI management system | The auditor's approved-server inventory, policy file and audit trail are the kind of operational evidence an AI management system expects for tool and plugin governance |
| OWASP MCP Top 10 and OWASP Top 10 for Agentic Applications 2026 | The auditor's entire check catalogue, with both mappings on every finding and the unmapped category declared |

AI-specific legislation is moving quickly. Any date or obligation cited in a
real assessment should be checked against the current text rather than against
this table.

## How to read this

Each row says what evidence a project *produces*, not that a control is
*satisfied*. Satisfying a control needs an organization, a scope statement, an
operating record and an auditor. What these tools do is make the evidence
cheap to produce and hard to fake, which is the part engineering can
contribute.
