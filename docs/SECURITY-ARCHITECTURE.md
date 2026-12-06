# Security architecture of the portfolio itself

Maintainer: Andrés Ramírez.

This document is about the repository, not about the systems its projects
audit. A security portfolio that is itself insecurely engineered is an
argument against its author, so the controls below are applied to this code.

## Trust boundaries

```mermaid
flowchart TB
  subgraph Untrusted
    L[Telemetry and scanner inputs]
    F[Public feeds: KEV, EPSS, NVD, OSV]
    M[MCP configs and tool manifests]
  end
  subgraph Deterministic core
    P[Parsers with explicit schemas]
    E[Engines: pure functions, clock injected]
  end
  subgraph Outputs
    R[Reports on disk]
    A[Artifacts: SARIF, CBOM, VEX]
  end
  subgraph Third parties
    S[SIEM · chat · ticketing]
  end
  L --> P
  F --> P
  M --> P
  P --> E
  E --> R
  E --> A
  E -->|only with --send| S
  K[(Secrets: environment only)] -->|resolved at send time| S
```

Every input crossing into the deterministic core is parsed by code that
declares its expected shape and refuses the rest. The core never reaches the
network. Nothing leaves for a third party without an explicit flag.

## Controls applied to this repository

| Control | Implementation |
|---|---|
| Secret detection before publication | `scripts/secret_scan.py` in CI and in the pre-commit hook, with a reasoned baseline and SARIF output |
| No credentials in the repository | every integration takes `${env:NAME}`; the scanner enforces it; `.gitignore` covers `.env`, keys and state files |
| Secrets never in output | findings carry a truncated SHA-256 fingerprint, length and entropy; authorization headers are redacted from every delivery log |
| Software inventory | `scripts/sbom.py` emits a CycloneDX 1.6 SBOM, including the claim that no project has a third-party runtime dependency |
| Catalogue and documentation conformance | `scripts/validate_foundation.py` cross-checks the roadmap against the domain READMEs, resolves every local link, and requires bilingual documentation, architecture docs and tests for any project marked implemented |
| Static analysis | CodeQL on push and pull request |
| Dependency review | GitHub dependency review on pull requests; Dependabot for actions and Python |
| Workflow least privilege | `permissions: contents: read` by default, elevated per job only where a job needs to upload SARIF |
| Reproducibility | deterministic cores, injected clocks, cached feeds; tests never touch the network |
| Spreadsheet injection | every CSV writer neutralizes leading `=`, `+`, `-`, `@`, tab and newline |
| Input size guards | every parser caps file size and record counts before reading |
| No overwrite by default | report writers refuse to replace existing output unless `--overwrite` is passed |
| Authorized action only | the only project that opens network connections to a target, the PQC TLS probe, refuses to run without `--authorized` |

## What CI runs

| Workflow | Purpose |
|---|---|
| `foundation.yml` | catalogue and documentation conformance |
| `cybersecurity.yml` | every security project's unit tests and command line, on two Python versions |
| `security.yml` | repository secret scan, SBOM generation, and the AI agent auditor over this repository's own configuration, uploaded as SARIF |
| `codeql.yml` | static analysis |
| `cloud-migration.yml` | the original MVP's tests |

## Deliberate non-goals

This repository does not host a service, accept user input at runtime, or
store data. There is no authentication layer to harden because there is
nothing to authenticate to. The threat model in
[THREAT-MODEL.md](THREAT-MODEL.md) therefore concentrates on input handling,
output hygiene, supply chain and the integrity of the build, which is where
the real exposure of a tool like this lives.
