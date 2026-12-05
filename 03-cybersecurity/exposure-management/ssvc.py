"""SSVC decision engine: exploitation, automatability, impact and mission.

CISA's BOD 26-04 moved federal remediation timelines off CVSS base scores and
onto Stakeholder-Specific Vulnerability Categorization. The reasoning
generalizes beyond federal agencies: a 9.8 nobody can reach and nobody is
exploiting does not outrank a 6.5 being used in the wild against an exposed
system.

SSVC is designed to be stakeholder-specific, so the tree below is **this
lab's policy**, expressed in SSVC's decision points and CISA's outcome set
(Track, Track*, Attend, Act). It is additive and auditable rather than a
thirty-six row table nobody can argue with, and it can be replaced wholesale
with `--tree`. It is not a reproduction of CISA's published tree; an
organization adopting SSVC is expected to publish its own, which is the point
of the method.
"""
from __future__ import annotations

from datetime import date, timedelta

OUTCOMES = ("Track", "Track*", "Attend", "Act")
POINTS = {
    "exploitation": {"none": 0, "poc": 2, "active": 4},
    "automatable": {"no": 0, "yes": 1},
    "technical_impact": {"partial": 0, "total": 2},
    "mission_wellbeing": {"low": 0, "medium": 1, "high": 2},
}
CODES = {
    "exploitation": {"none": "N", "poc": "P", "active": "A"},
    "automatable": {"no": "N", "yes": "Y"},
    "technical_impact": {"partial": "P", "total": "T"},
    "mission_wellbeing": {"low": "L", "medium": "M", "high": "H"},
}
LABELS = {"exploitation": "E", "automatable": "A",
          "technical_impact": "T", "mission_wellbeing": "M"}
THRESHOLDS = ((7, "Act"), (5, "Attend"), (2, "Track*"), (0, "Track"))
DEFAULT_SLA_DAYS = {"Act": 2, "Attend": 14, "Track*": 45, "Track": 90}
EXPOSURE_TO_MISSION = {"internet": "high", "dmz": "high", "partner": "medium",
                       "internal": "medium", "isolated": "low"}
CRITICALITY_TO_MISSION = {"critical": "high", "high": "high",
                          "medium": "medium", "low": "low"}


class SsvcError(ValueError):
    """Raised when a decision point carries a value outside its enumeration."""


def validate(points):
    for name, value in points.items():
        if name not in POINTS:
            raise SsvcError(f"unknown decision point: {name}")
        if value not in POINTS[name]:
            raise SsvcError(f"{name}: {value!r} is not one of "
                            f"{', '.join(POINTS[name])}")
    missing = [name for name in POINTS if name not in points]
    if missing:
        raise SsvcError(f"missing decision points: {', '.join(missing)}")
    return points


def mission_wellbeing(criticality, exposure):
    """Derive mission and well-being impact from asset context.

    Taking the stronger of criticality and exposure is deliberate: an exposed
    system of modest importance and an internal system of high importance are
    both reasons to act sooner, and neither should be averaged away.
    """
    order = {"low": 0, "medium": 1, "high": 2}
    from_criticality = CRITICALITY_TO_MISSION.get(str(criticality).lower(),
                                                  "medium")
    from_exposure = EXPOSURE_TO_MISSION.get(str(exposure).lower(), "medium")
    return max((from_criticality, from_exposure), key=lambda v: order[v])


def exploitation(kev=False, epss=0.0, exploit_known=False, threshold=0.10):
    """Map available threat signals onto the Exploitation decision point.

    KEV membership is evidence of exploitation in the wild and outranks any
    probability estimate. EPSS above the threshold or a public exploit is
    evidence of capability, which is 'poc', not 'active'. Treating a high EPSS
    score as active exploitation overstates what EPSS measures: it predicts
    activity in the next thirty days, it does not observe it.
    """
    if kev:
        return "active"
    if exploit_known or float(epss or 0) >= threshold:
        return "poc"
    return "none"


def technical_impact(cvss_metrics):
    """Total when the vulnerability yields full control of the component."""
    if not cvss_metrics:
        return "partial"
    high = {"H"}
    if cvss_metrics.get("_version") == "4.0":
        triad = [cvss_metrics.get(key, "N") for key in ("VC", "VI", "VA")]
    else:
        triad = [cvss_metrics.get(key, "N") for key in ("C", "I", "A")]
    if sum(1 for value in triad if value in high) >= 2:
        return "total"
    if cvss_metrics.get("S") == "C" and "H" in triad:
        return "total"
    return "partial"


def decide(points, tree=None):
    """Return the SSVC outcome, its score and the reason it was reached."""
    validate(points)
    if tree:
        key = "|".join(points[name] for name in
                       ("exploitation", "automatable", "technical_impact",
                        "mission_wellbeing"))
        if key not in tree:
            raise SsvcError(f"decision tree has no entry for {key}")
        outcome = tree[key]
        if outcome not in OUTCOMES:
            raise SsvcError(f"tree returned an unknown outcome: {outcome}")
        return {"outcome": outcome, "score": None, "policy": "external tree",
                "overrides": []}
    score = sum(POINTS[name][value] for name, value in points.items())
    outcome = next(label for floor, label in THRESHOLDS if score >= floor)
    overrides = []
    if points["exploitation"] == "active" and \
            points["mission_wellbeing"] == "high":
        if outcome != "Act":
            overrides.append("active exploitation against a high mission "
                             "impact asset is always Act")
        outcome = "Act"
    if points["exploitation"] == "active" and \
            points["technical_impact"] == "total" and outcome == "Track*":
        overrides.append("active exploitation with total technical impact "
                         "is at least Attend")
        outcome = "Attend"
    return {"outcome": outcome, "score": score, "policy": "lab additive policy",
            "overrides": overrides}


def vector(points, outcome, evaluated=None):
    """Encode the decision as an SSVC vector string."""
    validate(points)
    stamp = (evaluated or date.today()).isoformat()
    parts = [f"{LABELS[name]}:{CODES[name][points[name]]}"
             for name in ("exploitation", "automatable", "technical_impact",
                          "mission_wellbeing")]
    return "SSVCv2/" + "/".join(parts) + f"/D:{outcome}/{stamp}/"


def due_date(outcome, discovered, sla_days=None, kev_due=None):
    """Remediation due date. A KEV catalogue due date always wins."""
    if kev_due:
        return kev_due
    days = (sla_days or DEFAULT_SLA_DAYS)[outcome]
    return (discovered + timedelta(days=days)).isoformat()


def assess(*, criticality, exposure, kev=False, epss=0.0,
           exploit_known=False, cvss_metrics=None, automatable=None,
           discovered=None, sla_days=None, kev_due=None, tree=None,
           epss_threshold=0.10):
    """Run the full SSVC assessment for one vulnerability on one asset."""
    if automatable is None:
        metrics = cvss_metrics or {}
        remote = metrics.get("AV") in ("N", "A")
        no_interaction = metrics.get("UI", "N") == "N"
        automatable = "yes" if (remote and no_interaction) else "no"
    points = {
        "exploitation": exploitation(kev, epss, exploit_known, epss_threshold),
        "automatable": automatable,
        "technical_impact": technical_impact(cvss_metrics),
        "mission_wellbeing": mission_wellbeing(criticality, exposure),
    }
    decision = decide(points, tree)
    discovered = discovered or date.today()
    return {
        "decision_points": points,
        "outcome": decision["outcome"],
        "policy_score": decision["score"],
        "policy": decision["policy"],
        "overrides": decision["overrides"],
        "vector": vector(points, decision["outcome"], discovered),
        "due_date": due_date(decision["outcome"], discovered, sla_days, kev_due),
        "sla_days": (kev_due and "per KEV catalogue")
        or (sla_days or DEFAULT_SLA_DAYS)[decision["outcome"]],
    }
