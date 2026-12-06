# Changelog

## 0.5.0 — Virtualization Capacity Planner

- Offline capacity, growth, N+1 failure and consolidation simulation with synthetic fixtures and tests.
- No live hypervisor integration.

## 0.4.0 — Security section

- Four implemented cybersecurity projects, standard library only, with 309
  unit tests and no network access in any test:
  - **Threat Detection Lab** — detection-as-code engine. Normalizers for Linux
    auth syslog, Combined Log Format, Windows Security and firewall telemetry
    onto one canonical contract; 16 rules across match, threshold, sequence
    and first-seen types, each carrying mandatory positive and negative
    fixtures; OCSF 1.9 Detection Findings; incident correlation along the
    ATT&CK v19 kill chain, including the Defense Evasion split into Stealth
    and Defense Impairment; Sigma 2.0, KQL, SPL and ATT&CK Navigator export
    with translation gaps declared; delivery to Elasticsearch, Splunk HEC,
    Microsoft Sentinel, Slack, Teams, Jira and ServiceNow.
  - **Exposure Management** — risk-based vulnerability prioritization. Verified
    CVSS v3.1 implementation (base, temporal, environmental); CVSS v4.0 vector
    parsing with scoring honestly deferred; CISA KEV, EPSS, NVD 2.0 and OSV
    clients with on-disk caching and explicit degradation; SSVC decisions in
    the direction of BOD 26-04; remediation waves with generated Ansible
    playbooks; CycloneDX 1.6 VEX; exception register with approver and expiry.
  - **PQC Readiness Auditor** — cryptographic inventory and migration planning.
    Minimal DER reader for X.509 with no dependency; discovery from
    certificates, authorized TLS probing, SSH policy and source trees;
    classification against NIST IR 8547 on two independent axes; Mosca's
    inequality for harvest-now-decrypt-later exposure; CycloneDX 1.6 CBOM;
    waves anchored to published deadlines with their sources.
  - **AI Agent Security Auditor** — MCP configuration and tool manifest review
    against the OWASP MCP Top 10 and the OWASP Agentic Top 10, with token
    passthrough detection, tool poisoning checks including invisible
    characters, a published posture score and SARIF 2.1.0 for code scanning.
- Repository security and governance layer: secret scanning with a reasoned
  baseline, CycloneDX SBOM, rewritten conformance validator that cross-checks
  the roadmap against the domain READMEs and enforces the engineering
  standards, CodeQL, dependency review, Dependabot, pre-commit hooks,
  least-privilege workflow permissions and a security.txt.
- Governance documentation: STRIDE threat model of the portfolio itself with
  accepted risks named, security architecture, control mapping to NIST CSF
  2.0, ISO/IEC 27001:2022 Annex A, CIS Controls v8.1, NIS2 Article 21 and AI
  governance frameworks, and six architecture decision records.
- Catalogue grown from 40 to 42 projects; the validator no longer asserts a
  hard-coded total and instead checks that the roadmap and the domain READMEs
  agree.

## 0.3.0 — Migration Studio

- Interactive local dashboard, dependency-aware wave planning and export.
- Synthetic demo, operator guide and automated dashboard tests.

## 0.2.0 — Cloud Migration Toolkit MVP

- Offline Python CLI, synthetic fixtures, JSON/CSV reports, unit tests and CI.
- No live cloud integrations or production data.

## 0.1.0 — Foundation

- Bilingual documentation, ten domains and forty planned projects.
- Security and confidentiality policy, engineering standards and first project design.
- No functional project implementations yet.
