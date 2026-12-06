# 0002 — Dry run by default for every outbound integration

Status: accepted · 2026-12-05

## Context

These tools write to other people's systems: a SIEM index, a chat channel, a
ticket queue, a security incident record. A mistake in a selector or a
threshold does not produce a bad report, it produces four hundred tickets. The
first run of an automation is also the run most likely to be wrong.

## Decision

No integration sends anything unless `--send` is passed. Without it, each
target writes the exact request it would have made to a delivery log: method,
URL, redacted headers and payload size. Ticket creation needs a second flag,
`--open-cases`, because creating a record in someone else's system is a
different class of action from shipping telemetry.

Each target also carries its own severity or outcome floor: the data lake
takes everything, chat takes high and above, the ticket queue takes critical.

Secrets are `${env:NAME}` references resolved at send time. During a dry run a
missing variable produces a warning and a visible placeholder, so CI can
render every request without holding credentials; with `--send` it is a hard
failure.

## Consequences

An operator can see precisely what automation would do before it does it, and
can commit the configuration to a repository without committing secrets.

Cost: two flags to remember, and a dry run that looks like success while
having delivered nothing. The delivery log states its mode on every line, and
the run summary reports it.
