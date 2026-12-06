# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
  A[Client configs:<br/>claude_desktop_config.json<br/>.mcp.json · .cursor · .vscode] --> N[Normalize servers]
  B[Tool manifests] --> T[Tool checks]
  N --> C[Checks: MCP01-MCP10]
  P[(Approved inventory<br/>and policy)] --> C
  C --> S[Posture score]
  T --> C
  C --> M[Markdown report]
  C --> V[SARIF 2.1.0]
  C --> D[CSV · JSON inventory]
  V --> G[GitHub code scanning]
```

## Configuration is the control surface

The Model Context Protocol has become the common way for agents to reach
tools, and the specification defines no normative security requirements. What
a server is allowed to do is therefore decided entirely by its configuration
entry: the command it runs, the filesystem roots it is handed, the credentials
placed in its environment, and whether anyone approved it. That file is what
this auditor reads.

Nothing is executed and nothing is contacted. An auditor that launches the
servers it is auditing has already lost the argument, and configuration review
is also the only form of this check that can run on a pull request — which is
the moment a server is actually added.

## Two mappings per finding

Every finding carries an **OWASP MCP Top 10** category and an **OWASP Top 10
for Agentic Applications (2026)** category, because they answer different
questions. MCP01 says what is wrong with the configuration; ASI03 says what an
adversary does with it. A plaintext token is MCP01 as a defect and ASI03 as an
identity and privilege abuse path.

No check maps to ASI09. The gap is printed in the report rather than filled
with an approximate mapping, because a coverage table that quietly invents a
mapping is worse than one with a hole in it.

## Secret detection

Pattern matching first, entropy second, and the value never leaves the
process. Findings carry a truncated SHA-256 fingerprint, a length and an
entropy figure, which is enough to deduplicate and to confirm a rotation
without the report becoming a second copy of the credential.

False positives are removed by precision, not by raising thresholds:
references to secret stores (`${env:NAME}`, `op://`, `vault:`), scheme
prefixes (`Bearer ${env:TOKEN}`), placeholders, and filesystem paths are
excluded by rule. Lowering the entropy bar instead would hide the findings
that matter in noise, which is how scanners end up switched off.

## Token passthrough

Credential reuse is detected by fingerprint across servers. MCP security
guidance forbids token passthrough for a concrete reason: if the same token is
handed to several servers, compromising the least trustworthy one yields
access everywhere that token is accepted. Fingerprinting finds this without
the report ever naming the secret.

## Posture score

```
score = 100 - (sum of severity weights / number of servers), floored at 0
weights: critical 20 · high 10 · medium 4 · low 1 · info 0
```

Published rather than implied, and normalized by server count so adding a
well-configured server does not look like a regression.

## SARIF

SARIF 2.1.0 is the integration that changes behaviour. The same findings
uploaded to code scanning appear as annotations on the pull request that
introduced the configuration, with `security-severity` so they rank against
everything else, and stable `partialFingerprints` so an unchanged finding is
not re-raised as new.

## Limitations

This audits configuration and manifests, not running agents: a server that
behaves differently at runtime than its manifest claims will pass. Tool
poisoning detection is pattern-based, so it catches the published techniques
and not an adversary who writes carefully. Discovery looks for known
filenames, so a client using a path not in the list is invisible — the report
lists what it searched for, and finding nothing is treated as an error rather
than a pass. The OWASP lists move; verify both against the current
publications before using this output for a compliance claim.
