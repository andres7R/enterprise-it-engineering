# Security and confidentiality policy

Maintainer: Andrés Ramírez. Disclosure contact: [.well-known/security.txt](.well-known/security.txt).

## Reporting a vulnerability

Report privately through the [maintainer profile](https://github.com/andres7R).
Do not open a public issue containing exploit details or sensitive
information. A report will be acknowledged, and the fix and credit handled in
the open once a fix exists.

## What may never be published here

Only authorized laboratories and independently created synthetic datasets are
allowed. Never publish credentials, tokens, personal data, internal IP
addresses or hostnames, employer names in case studies, production logs,
screenshots, configurations, proprietary code or internal documents.

Do not copy or merely redact production exports; generate fixtures from
scratch. Use documentation address ranges (RFC 5737, RFC 3849) and fictitious
organizations. Synthetic vulnerability identifiers use a deliberately
unassigned CVE range so that invented exploitation data is never attributed to
a real vulnerability.

Review every diff before publication, including metadata and images. Never
commit secrets; use environment variables or a secret store. If sensitive data
is exposed by accident, revoke the affected credentials first and then assess
history removal.

## How the policy is enforced

A policy without a check is an intention. These run in CI on every push and in
the pre-commit hook on every commit:

| Check | Enforces |
|---|---|
| [`scripts/secret_scan.py`](scripts/secret_scan.py) | no credential-shaped value reaches a commit. Findings never contain the value, only a fingerprint; accepted findings and fixture paths are declared individually with reasons |
| [`scripts/validate_foundation.py`](scripts/validate_foundation.py) | the catalogue cannot drift, every local link resolves, and any project marked implemented has bilingual documentation, architecture docs and tests |
| [`scripts/sbom.py`](scripts/sbom.py) | the inventory of components, and the zero-third-party-runtime-dependency claim |
| [AI Agent Security Auditor](03-cybersecurity/ai-agent-security-auditor/README.md) | this repository's own agent and MCP configuration, as SARIF |
| CodeQL, dependency review, Dependabot | static analysis and supply chain |

## Engineering rules that exist for security reasons

- Outbound integrations are dry run by default and send nothing without
  `--send`; credentials are `${env:NAME}` references resolved at send time and
  redacted from every log ([ADR 0002](docs/adr/0002-dry-run-by-default.md)).
- The only tool that opens a connection to a scanned target refuses to run
  without an explicit `--authorized` flag.
- Every parser enforces size and record limits; every CSV writer neutralizes
  spreadsheet formula prefixes; report writers never overwrite without
  `--overwrite`.
- Limitations are printed in the output itself, not only in a README
  ([ADR 0004](docs/adr/0004-declare-limitations-in-output.md)).

## Claims

No production deployment, compliance certification or successful test is
claimed without evidence in the repository. The [control
mapping](docs/COMPLIANCE-MAPPING.md) states what evidence each project
produces, not that any control is satisfied. The [threat
model](docs/THREAT-MODEL.md) names the accepted risks of this repository
rather than implying there are none.
