# 0001 — Standard library only

Status: accepted · 2026-12-05

## Context

These tools are most useful on the hosts that are hardest to install software
on: a collector in a restricted segment, a jump host under change control, an
appliance with a vendor-managed Python. A dependency list is a reason not to
run the tool, and a dependency is also a supply chain that has to be reviewed
before anything it produces can be trusted.

## Decision

Every project's runtime is the Python standard library. No third-party
packages for parsing, HTTP, cryptography, YAML or reporting. Where a format
is needed, it is implemented: a minimal DER reader for X.509, a YAML emitter
for Sigma output, `urllib.request` for REST.

The Cloud Migration Toolkit's optional Streamlit dashboard is the single
exception, and it is optional, separately declared and not required by the
command line tool or its tests.

## Consequences

Accepted cost: more code to own and test. The DER reader handles what a crypto
inventory needs and refuses everything else; the YAML emitter covers the
structures the exporter produces and nothing more. Both are tested against
real artefacts rather than assumed correct.

Accepted limitation: CVSS v4.0 scoring is not implemented, because it requires
FIRST's MacroVector lookup table, which is their content to distribute. The
tool parses and validates v4.0 vectors, reports the nomenclature, uses them
for the SSVC decision, and accepts the table if an operator supplies it.
Guessing those numbers would have been worse than the gap.

Gained: `python tool.py` works on a clean interpreter, the SBOM says zero
third-party runtime dependencies and means it, and CI needs no package
installation step to run the tests.
