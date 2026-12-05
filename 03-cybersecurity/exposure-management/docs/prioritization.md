# Prioritization policy

Maintainer: Andrés Ramírez.

## Decision points

| Point | Values | Source |
|---|---|---|
| Exploitation | none, poc, active | KEV membership, EPSS, exploit evidence |
| Automatable | no, yes | derived from attack vector and user interaction |
| Technical impact | partial, total | CVSS impact triad and scope change |
| Mission and well-being | low, medium, high | asset criticality and exposure |

Exploitation is deliberately conservative: KEV membership is `active`, a high
EPSS score or a public exploit is `poc`, and everything else is `none`.
Promoting a high EPSS score to `active` would overstate what EPSS measures.

## Lab policy

Additive, so that any decision can be explained in one line:

```
exploitation      none 0 · poc 2 · active 4
automatable       no 0 · yes 1
technical impact  partial 0 · total 2
mission           low 0 · medium 1 · high 2

score >= 7  Act          score 5-6  Attend
score 2-4   Track*       score 0-1  Track
```

Two overrides, recorded on every decision that uses them:

- active exploitation against a high mission impact asset is always **Act**
- active exploitation with total technical impact is at least **Attend**

Replace all of this with `--tree`, a JSON mapping of
`exploitation|automatable|technical_impact|mission_wellbeing` to an outcome. A
tree with no entry for a combination is an error, not a silent default.

## Service levels

| Outcome | Default | Meaning |
|---|---:|---|
| Act | 2 days | emergency change, out of window if necessary |
| Attend | 14 days | next scheduled window |
| Track* | 45 days | planned, monitored for change in exploitation |
| Track | 90 days | routine patch cycle |

A KEV catalogue due date always wins. Override the rest with `--sla`, which
must define every outcome: a partial override would silently leave some
findings on defaults nobody chose.

## Mapping asset context

| Criticality | CVSS requirement | Mission |
|---|---|---|
| critical, high | H | high |
| medium | M | medium |
| low | L | low |

| Exposure | Mission |
|---|---|
| internet, dmz | high |
| partner, internal | medium |
| isolated | low |

Mission takes the **stronger** of the two signals rather than an average. An
exposed system of modest importance and an internal system of high importance
are both reasons to move sooner, and averaging would erase both.

## The two numbers that justify the method

Every run reports how often severity and priority disagree:

- **high CVSS, not urgent** — nothing is exploiting it, it is not reachable, or
  the asset does not carry the mission
- **moderate CVSS, urgent** — it is being exploited, or it sits on an exposed,
  high-value asset

Both are reported whichever way they fall. If either were permanently zero,
prioritization would be adding nothing and the programme should simplify.
