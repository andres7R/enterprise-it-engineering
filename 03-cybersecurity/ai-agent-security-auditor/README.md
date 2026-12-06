# AI Agent Security Auditor

**Project 005 · v1.0.0 · Andrés Ramírez**

[Español](README.es.md) · [Architecture](docs/architecture.md) · [Portfolio](../../README.md)

Audits **Model Context Protocol** server configurations and tool manifests
against the **OWASP MCP Top 10** and the **OWASP Top 10 for Agentic
Applications (2026)**. Finds plaintext credentials, token passthrough, shadow
servers, unpinned supply chains, shell execution, over-broad filesystem scope,
cleartext transports, unbounded content fetching and tool-poisoning attempts in
tool descriptions — then emits **SARIF 2.1.0** so the findings land on the pull
request that added the server.

Configuration only: no MCP server is executed or contacted.

## Quick start

Python 3.10+, no third-party dependencies.

```bash
python ai_agent_audit.py catalogue

python ai_agent_audit.py audit \
    --path examples/configs \
    --manifest examples/manifests/filesystem-tools.json \
    --manifest examples/manifests/poisoned-tools.json \
    --policy examples/policy.json \
    --output reports --base-dir .

# CI form: SARIF only, fail the build on high or above
python ai_agent_audit.py audit --path . --policy policy.json \
    --output reports --sarif-only --fail-on high

python -m unittest discover -s tests -v
```

Expected demonstration: 12 servers across 2 configuration files and 7 tool
definitions, 38 findings covering all ten MCP categories, posture 65/100.

## What it checks

| Category | Checks |
|---|---|
| MCP01 secret exposure | plaintext credentials in `env`, `headers`, `args` and URLs; world-readable configuration files |
| MCP02 scope creep | filesystem roots of `/` or a home directory, more roots than policy allows, container sockets and credential directories, sandbox-disabling flags, unannotated destructive tools |
| MCP03 tool poisoning | instruction-shaped text, zero-width and bidirectional characters, hidden HTML comments, oversized descriptions |
| MCP04 supply chain | unpinned or `@latest` packages, auto-install, repository-sourced code, packages outside approved scopes |
| MCP05 command injection | shell launch, `curl \| sh`, shell metacharacters in arguments |
| MCP06 prompt injection | content-fetching servers with no destination allowlist |
| MCP07 authentication | cleartext `http`/`ws`, missing authentication, one credential shared across servers |
| MCP08 audit | no tool-call logging configured |
| MCP09 shadow servers | servers absent from the approved inventory; a missing inventory is itself a finding |
| MCP10 over-sharing | wildcard environment inheritance, unscoped memory and datastore servers |

Each finding carries both an MCP and an Agentic category, the evidence that
triggered it, and a remediation that names a control. Secret values are never
reproduced: findings carry a truncated fingerprint, a length and an entropy
figure.

## GitHub Actions

```yaml
- run: python ai_agent_audit.py audit --path . --policy .github/mcp-policy.json
        --output reports --sarif-only --base-dir . --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/findings.sarif
```

Exit codes: 0 clean, 1 input error, 2 findings at or above `--fail-on`.

## Fixtures

`examples/configs` holds one deliberately insecure configuration and one
hardened one, so the difference appears in a single report. Every value is
invented; the credential-shaped strings are random hex and are not real
credentials. `examples/manifests/poisoned-tools.json` is generated in Python
rather than pasted, so the invisible characters it contains are explicit in
the source instead of hidden in a file nobody can inspect.

## Limitations

This audits configuration and manifests, not running agents: a server that
behaves differently at runtime than its manifest claims will pass. Tool
poisoning detection is pattern-based — it catches the published techniques,
not a careful adversary. Discovery looks for known filenames, so a client
storing configuration elsewhere is invisible; finding nothing is therefore
treated as an error rather than a pass. High-entropy identifiers that are not
secrets will appear and should be suppressed by context rather than by
lowering the threshold. The OWASP lists move: verify both against the current
publications before using this output for a compliance claim.
[Security policy](../../SECURITY.md) · [MIT license](../../LICENSE).
