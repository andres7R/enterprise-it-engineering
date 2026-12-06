# Enterprise IT Engineering

**Designing, securing and automating enterprise technology infrastructure.**

[Español](README.es.md) · [Roadmap](docs/ROADMAP.md) · [Security policy](SECURITY.md) · [Security architecture](docs/SECURITY-ARCHITECTURE.md) · [Threat model](docs/THREAT-MODEL.md) · [Control mapping](docs/COMPLIANCE-MAPPING.md)

Independent professional portfolio by **Andrés Ramírez**, Cloud & Cybersecurity Engineer. Projects demonstrate reproducible engineering solutions using exclusively synthetic data, independently created code and authorized labs. No employer endorsement or production deployment is implied.

## Engineering domains

| Domain | Projects | Status |
|---|---:|---|
| [Cloud Computing](01-cloud-computing/README.md) | 4 | 1 MVP, 3 planned |
| [Virtualization & Storage](02-virtualization/README.md) | 4 | 1 implemented, 3 planned |
| [Cybersecurity](03-cybersecurity/README.md) | 8 | **4 implemented**, 4 planned |
| [Systems Administration](04-systems-administration/README.md) | 4 | Planned |
| [Network Engineering](05-network-engineering/README.md) | 4 | Planned |
| [Infrastructure Automation](06-infrastructure-automation/README.md) | 4 | Planned |
| [DevSecOps](07-devsecops/README.md) | 4 | Planned |
| [Governance, Risk & Compliance](08-governance-risk-compliance/README.md) | 4 | Planned |
| [Applied Artificial Intelligence](09-applied-artificial-intelligence/README.md) | 3 | Planned |
| [Technical Labs & Education](10-technical-labs/README.md) | 3 | Planned |

## Current status

v0.5.0 — six implemented projects, 36 planned. The cybersecurity domain is
the deepest: four production-shaped tools, 309 unit tests, and outbound
integrations that stay dry run until someone opts in.

| Project | What it does | Standards it targets |
|---|---|---|
| [Threat Detection Lab](03-cybersecurity/threat-detection-lab/README.md) | detection-as-code engine with multi-source normalization, incident correlation and SIEM delivery | OCSF 1.9, Sigma 2.0, ATT&CK v19 |
| [Exposure Management](03-cybersecurity/exposure-management/README.md) | threat-informed vulnerability prioritization, remediation waves and VEX | CVSS v3.1, EPSS, CISA KEV, SSVC per BOD 26-04, CycloneDX 1.6 VEX |
| [PQC Readiness Auditor](03-cybersecurity/pqc-readiness-auditor/README.md) | cryptographic inventory, CBOM and post-quantum migration planning | NIST IR 8547, CNSA 2.0, CycloneDX 1.6 CBOM |
| [AI Agent Security Auditor](03-cybersecurity/ai-agent-security-auditor/README.md) | MCP configuration and tool manifest review for agentic estates | OWASP MCP Top 10, OWASP Agentic Top 10, SARIF 2.1.0 |
| [Virtualization Capacity Planner](02-virtualization/capacity-planner/README.md) | cluster capacity, N+1 failure simulation and consolidation | — |
| [Capacity & Licensing Planner](02-virtualization/capacity-planner/README.md) | cluster capacity, N+1/N+2 failover, per-core licensing and consolidation planning | per-core licensing policy, CycloneDX-independent |
| [Cloud Migration Toolkit](01-cloud-computing/cloud-migration-toolkit/README.md) | offline VMware-to-OpenStack assessment and wave planning | — |

## Engineering rules these share

Deterministic cores with the clock and the network as parameters, so the same
inputs always produce the same output and CI never depends on a third party.
Synthetic fixtures generated from scratch. Outbound integrations that print
the request they would make and send nothing until `--send` is passed.
Credentials by environment reference only, redacted from every log.
Limitations declared in the output itself, not only in the README.

## Principles

Reproducibility, secure defaults, least privilege, transparent testing and privacy by design. No confidential, proprietary or production information is permitted.

## Maintainer

Andrés Ramírez · [GitHub](https://github.com/andres7R)

[MIT License](LICENSE)
