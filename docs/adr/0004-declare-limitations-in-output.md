# 0004 — Declare limitations in the output, not only the README

Status: accepted · 2026-12-05

## Context

Nobody reads the README of a tool whose report they were handed. The
limitations that matter — this baseline is dataset-relative, this coverage map
has five uncovered tactics, this scanner output was not verified — matter most
at the moment someone acts on the report.

## Decision

Every report carries its own limitations section, and the specific gaps are
computed rather than written once:

- the ATT&CK coverage report prints uncovered tactics and techniques resting
  on a single immature rule, on every run
- the Sigma export manifest records which rules could not be translated
  faithfully, instead of shipping a lossy translation
- the exposure plan prints how many findings had no CVSS vector and how many
  have no EPSS score, because a missing score is not a low score
- the PQC report states that its planning horizon is a policy date rather
  than a prediction, and that source matches prove reference rather than
  reachability
- the agent auditor prints the OWASP category it maps no check to

## Consequences

Reports are longer and less flattering. Coverage percentages that would look
better without a denominator are published with one.

This is the point: a security report that overstates its own confidence is the
failure mode that costs the most, and it is invisible until an incident.
