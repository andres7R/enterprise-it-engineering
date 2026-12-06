# DevSecOps

Maintainer: Andrés Ramírez.

All projects below are planned. The repository's own delivery pipeline,
however, is implemented and documented: it is the working example this domain
will build on.

- [ ] Secure CI/CD Pipeline
- [ ] Secure Django Application
- [ ] Container Security Auditor
- [ ] Infrastructure as Code Security

## Already implemented as repository infrastructure

| Control | Where |
|---|---|
| Secret detection before publication, with a reasoned baseline and SARIF output | [`scripts/secret_scan.py`](../scripts/secret_scan.py) |
| CycloneDX 1.6 SBOM, including the zero-runtime-dependency claim | [`scripts/sbom.py`](../scripts/sbom.py) |
| Catalogue, link and project conformance gate | [`scripts/validate_foundation.py`](../scripts/validate_foundation.py) |
| Detection rules that cannot merge without passing their own fixtures | [`.pre-commit-config.yaml`](../.pre-commit-config.yaml) |
| MCP and agent configuration audit with a SARIF gate | [`03-cybersecurity/ai-agent-security-auditor`](../03-cybersecurity/ai-agent-security-auditor/README.md) |
| CodeQL, dependency review, Dependabot, least-privilege workflow permissions | [`.github/workflows`](../.github/workflows) |

See [security architecture](../docs/SECURITY-ARCHITECTURE.md) for how these fit
together and [the decision records](../docs/adr/README.md) for why.

[Portfolio](../README.md) · [Roadmap](../docs/ROADMAP.md)
