# 0006 — Prioritize with SSVC rather than CVSS thresholds

Status: accepted · 2026-12-05

## Context

CVSS base scores describe how bad a flaw could be in a generic environment.
They say nothing about whether anyone is exploiting it, whether exploitation
can be automated, or what the affected system is for. Remediation programmes
built on a CVSS threshold spend their effort on whichever findings scored
highest, which is not the same as the findings that matter.

CISA reached the same conclusion for US federal agencies: BOD 26-04 requires
Stakeholder-Specific Vulnerability Categorization rather than CVSS base scores
to drive remediation timelines. The reasoning is not specific to government.

## Decision

The decision for each finding comes from SSVC: exploitation, automatability,
technical impact and mission and well-being impact, producing Track, Track*,
Attend or Act, with the service level derived from the outcome and a KEV
catalogue due date always taking precedence.

CVSS is retained, but for what it is good at: impact, recomputed with the
asset's own security requirements and reported with its nomenclature
(CVSS-B, BT, BE, BTE) so two scores are never compared across different metric
groups.

SSVC is designed to be stakeholder-specific, so the shipped tree is **this
lab's documented additive policy**, auditable in one table and replaceable
with `--tree`. It is not a reproduction of CISA's published tree.

## Consequences

Priority order stops matching severity order, which needs explaining to
stakeholders. The tool therefore reports the disagreement explicitly: how many
high-CVSS findings are not urgent, and how many moderate findings are. Both
numbers are printed whichever way they fall, and if either were permanently
zero the prioritization would be adding nothing.
