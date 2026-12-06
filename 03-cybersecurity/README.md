# Cybersecurity

Maintainer: Andrés Ramírez.

Four implemented projects; four planned. Each implemented project is offline,
deterministic, standard library only, and tested; each ships outbound
integrations that are dry run by default.

- [x] [Threat Detection Lab](threat-detection-lab/README.md) — detection-as-code engine: OCSF 1.9 findings, Sigma 2.0 export, ATT&CK v19 coverage, SIEM and ticket delivery
- [x] [Exposure Management](exposure-management/README.md) — risk-based vulnerability prioritization: CVSS v3.1, EPSS, CISA KEV and SSVC per BOD 26-04, with remediation waves and VEX
- [x] [PQC Readiness Auditor](pqc-readiness-auditor/README.md) — cryptographic inventory, CycloneDX 1.6 CBOM and migration planning against NIST IR 8547
- [x] [AI Agent Security Auditor](ai-agent-security-auditor/README.md) — MCP configuration and tool manifest review against the OWASP MCP and Agentic Top 10, with SARIF output
- [ ] Linux Threat Detection Toolkit
- [ ] Web Security Assessment Lab
- [ ] Threat Intelligence Aggregator
- [ ] Incident Response Automation

## How these four fit together

The detection lab answers what is happening, exposure management answers what
to fix and by when, the PQC auditor answers what has to be replaced before a
published deadline, and the agent auditor answers what the estate's newest
attack surface is allowed to do. They share one set of engineering rules:
deterministic cores, synthetic fixtures, declared limitations, and delivery
that is dry run until someone passes `--send`.

[Portfolio](../README.md) · [Roadmap](../docs/ROADMAP.md) · [Security architecture](../docs/SECURITY-ARCHITECTURE.md) · [Threat model](../docs/THREAT-MODEL.md) · [Control mapping](../docs/COMPLIANCE-MAPPING.md)
