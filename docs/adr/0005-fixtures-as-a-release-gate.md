# 0005 — Detection rules cannot load without fixtures

Status: accepted · 2026-12-05

## Context

Detection-as-code is widely described as putting rules in version control.
That alone changes nothing: a rule in Git that has never been shown to fire,
and never been shown not to fire on benign activity, is an untested assertion
with a commit history.

## Decision

Every rule document must carry at least one true positive and one true
negative fixture, expressed as normalized events. `rules_lib.validate_rule`
refuses to load a rule without them, so a rule missing fixtures fails the
pack, not just a test.

Negative fixtures must be near misses — the same behaviour one event below the
threshold, or the authorized service account doing the same thing. A negative
that is obviously unrelated proves nothing.

Rule maturity (`experimental`, `test`, `stable`) feeds the coverage score, so
a technique covered only by experimental rules reports as thin coverage rather
than green.

## Consequences

Writing a rule takes longer, and tuning has to be encoded as a fixture rather
than applied as a silent threshold change. In exchange, the pack has a
meaningful release gate: 37 fixtures run in milliseconds in CI, and a rule
neutered by a careless edit fails its own test instead of quietly detecting
nothing.
