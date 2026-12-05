# Detection engineering workflow

Maintainer: Andrés Ramírez.

## Adding a rule

1. State the behaviour in one sentence, in terms of what an adversary does, not
   what a tool emits.
2. Decide the rule type from the question being asked, using the table in
   `docs/architecture.md`.
3. Write the selection against the canonical contract. Never use a vendor field
   name: it compiles today and breaks silently when the source changes.
4. Set severity and confidence separately. Severity is how bad it would be;
   confidence is how much the logic is trusted. A broad behavioural heuristic
   can be high severity and low confidence, and the queue needs to know both.
5. Write the fixtures before tuning. At least one true positive and one true
   negative, and make the negative a near miss: the same behaviour one event
   below the threshold, or the authorized account doing the same thing. A
   negative that is obviously unrelated proves nothing.
6. Write the triage note and map a runbook. A detection that reaches an analyst
   without a next step is a notification, not a detection.
7. Record known false positives honestly. The list is read during triage.
8. Run `python detection_engine.py validate` and `test`, then the full pipeline
   against the sample dataset to see where the rule lands in the queue.

## Promotion path

`experimental` to `test` to `stable`, carried in the rule's `status`. Status
feeds the coverage score, so a technique covered only by experimental rules
reports as thin coverage instead of green. Nothing is promoted without fixtures
that encode the reason it was tuned.

## Tuning

Prefer a filter in the rule when the exclusion is permanent and structural: a
configuration-management service account reading sudoers is not a detection
problem. Prefer the suppression register when the exclusion is temporary or
tied to an engagement, because entries there carry an approver and an expiry and
reappear when they lapse. Raising a threshold to silence an alert is the last
resort and should be recorded in the rule description.

## Measuring

Useful numbers, in order of usefulness:

- fixtures per rule, and whether the negatives are near misses
- findings per rule per run, and how many an analyst closed as benign
- techniques with only experimental coverage
- tactics with no coverage at all
- time between a rule firing and the first analyst action

The last one is the only measure of whether detection engineering produced
anything. The rest describe the pipeline.

## What this lab does not do

It does not claim coverage it cannot demonstrate: uncovered tactics are printed
in every coverage report. It does not translate rules to Sigma when the
semantics do not survive the translation; `sum` aggregation and `first_seen`
baselines are reported as partial in the export manifest. It does not act on
findings: `automation` is a label that a platform executes through its own
change path.
