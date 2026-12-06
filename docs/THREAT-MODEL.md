# Threat model

Maintainer: Andrés Ramírez. Method: STRIDE over the portfolio's own
components. Scope: this repository and the tools in it, not the estates they
audit.

## Assets worth protecting

1. The integrity of the published code — someone runs these tools against
   their own infrastructure.
2. The credentials operators configure for the integrations.
3. The accuracy of the output — a wrong finding wastes an engineer's day; a
   missing finding is worse.
4. The author's professional credibility, which is the actual product.

## Entry points

| Entry point | Who controls it |
|---|---|
| Telemetry files, scanner exports, SBOMs | the operator, or whatever produced them |
| Public feeds: CISA KEV, EPSS, NVD, OSV | third parties over the network |
| MCP configurations and tool manifests | partly the operator, partly upstream server authors |
| Certificates and TLS endpoints | the estate being audited |
| Rule packs, policies, suppression and exception registers | the operator |
| Pull requests and GitHub Actions | contributors and the CI platform |

## Findings

### Spoofing

**A poisoned feed changes remediation priority.** A compromised or
impersonated KEV or EPSS response could mark everything urgent or nothing
urgent. *Mitigations:* feeds are fetched over HTTPS with certificate
verification, cached on disk, and read from cache by default so an assessment
never silently depends on a live third party; the EPSS model date is stored
with every score; feed provenance is printed in the plan. *Residual:* no
signature verification, because these feeds publish none. An operator who
needs stronger assurance should mirror them internally.

**A malicious MCP server impersonates a trusted one.** Addressed as a finding
the auditor raises (MCP04, MCP09) rather than as a property of the auditor.

### Tampering

**Repository compromise distributes malicious tooling.** *Mitigations:*
branch-based workflow with reviewed pull requests, CodeQL, dependency review,
Dependabot, workflows pinned to major versions with `permissions:
contents: read` by default. *Residual:* actions are pinned by tag rather than
commit digest, which trades supply-chain strength for maintainability on a
single-maintainer repository; Dependabot is configured to raise the upgrades.

**Tampering with a rule pack or policy silently disables detection.**
*Mitigations:* rules fail to load without positive and negative fixtures, so a
rule neutered by an edit fails its own test; suppression and exception entries
require an approver and an expiry, and expired entries are reported rather
than applied; coverage reports print uncovered tactics on every run.

### Repudiation

**An operator cannot reconstruct why a finding was raised or a deadline set.**
*Mitigations:* every scoring formula is published in the architecture
documents; findings carry the rule, the evidence and the decision vector
(SSVC, ATT&CK, CVSS nomenclature); runs are reproducible from the same inputs
and a stable run identifier. *Residual:* no cryptographic signing of reports.

### Information disclosure

**A report becomes a second copy of a credential.** *Mitigations:* secret
findings never contain the value — only a truncated fingerprint, length and
entropy; delivery logs redact `Authorization`, `X-API-Key` and `Cookie`;
tests assert that serialized findings do not contain the fixture secrets.

**A fixture leaks something real.** *Mitigations:* every fixture is generated
from scratch with RFC 5737 documentation addresses, fictitious organizations
and CVE identifiers in a deliberately unassigned range; the secret scanner
runs over the whole repository with fixture paths declared individually and
with reasons, rather than excluded wholesale.

**The TLS prober reaches somewhere it should not.** A host:port list is an
SSRF primitive if it is accepted without thought. *Mitigations:* the probe
refuses to run without `--authorized`, takes targets only from an explicit
file or flag, performs no redirect following, and is never invoked by any
test. *Residual:* the tool cannot verify that the operator actually has
authorization; that is a procedural control, and the documentation says so.

### Denial of service

**A hostile input file exhausts memory or CPU.** *Mitigations:* every parser
enforces a file size cap, a line length cap and a record count cap before
reading; regular expressions avoid nested quantifiers on unbounded input;
threshold windows are non-overlapping so a large burst produces one finding
rather than thousands.

### Elevation of privilege

**A deployment of these tools runs with more privilege than it needs.**
*Mitigations:* the shipped systemd units run as dedicated unprivileged
accounts with `ProtectSystem=strict`, an empty `CapabilityBoundingSet`,
`NoNewPrivileges`, and a single writable path; the Ansible playbook creates a
`nologin` service account and installs configuration at mode 0640. *Residual:*
reading `/var/log/auth.log` requires group membership the playbook grants
explicitly, which is the minimum the detection use case needs.

**A CI workflow token is abused.** *Mitigations:* `contents: read` at the
workflow level, elevated to `security-events: write` only in the job that
uploads SARIF; no secrets are configured in this repository's workflows, so
there is nothing for a malicious pull request to exfiltrate.

## Accepted risks

| Risk | Why it is accepted |
|---|---|
| Actions pinned by tag, not digest | single-maintainer repository with Dependabot raising upgrades; digest pinning would be reviewed if contributors were added |
| No signing of reports or releases | no consumer currently verifies them; revisit if the tools are packaged for distribution |
| Public feeds unsigned | the publishers provide no signatures; caching and provenance reporting are the available compensating controls |
| Entropy-based secret detection produces false positives | tuned by precision rules rather than by lowering the threshold, because a quiet scanner is worse than a noisy one |
