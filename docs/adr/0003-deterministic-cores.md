# 0003 — Deterministic cores with the clock and network injected

Status: accepted · 2026-12-05

## Context

Security tools make claims that get challenged months later: why was this
finding raised, why was that deadline set, why did the queue look like this
during the incident. A tool whose output depends on the moment it ran, or on
what a third-party API returned that morning, cannot answer.

## Decision

Every engine is a pure function over its inputs. The clock arrives as a
parameter (`--today`). Feeds arrive as cached dictionaries, fetched only by an
explicit refresh. Ordering is total and specified: events by time then source
then line, groups by sorted key. Identifiers are digests of content, not
counters or timestamps — and `hashlib`, never Python's `hash()`, which is
salted per process and would make generated artefacts differ between runs.

Tests never open a socket.

## Consequences

The same inputs always produce byte-identical reports, which is asserted in
the test suites. A feed outage degrades an assessment and says so in the
provenance table instead of failing or, worse, silently changing the answer.
CI is fast and offline.

Cost: a feed refresh is a separate, deliberate step, so an operator who never
runs it will assess against a stale cache. The cache age is printed by the
feed status command and the provenance table, and `--require-feeds` turns
staleness into a failure where that matters.
