"""CVSS v3.1 scoring and v4.0 vector handling.

v3.1 is implemented completely and exactly: Base, Temporal and Environmental
groups with the specification's integer-arithmetic roundup, verified in the
test suite against published example vectors. Scanner exports usually carry
only the base score, so recomputing locally is what makes environmental
scoring possible at all.

v4.0 vectors are parsed, validated and classified by nomenclature (CVSS-B,
CVSS-BT, CVSS-BE, CVSS-BTE) but not scored. v4.0 base scoring requires FIRST's
published MacroVector lookup table, which is their content to distribute; it is
not reproduced here. Supply it with `load_v40_table()` to enable scoring, or
use the threat signals and SSVC decision, which is what BOD 26-04 moved federal
agencies towards anyway.
"""
from __future__ import annotations

import math
import re

V31_PREFIX = "CVSS:3.1"
V30_PREFIX = "CVSS:3.0"
V40_PREFIX = "CVSS:4.0"

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.00},
    "I": {"H": 0.56, "L": 0.22, "N": 0.00},
    "A": {"H": 0.56, "L": 0.22, "N": 0.00},
    "E": {"X": 1.00, "H": 1.00, "F": 0.97, "P": 0.94, "U": 0.91},
    "RL": {"X": 1.00, "U": 1.00, "W": 0.97, "T": 0.96, "O": 0.95},
    "RC": {"X": 1.00, "C": 1.00, "R": 0.96, "U": 0.92},
    "CR": {"X": 1.00, "H": 1.50, "M": 1.00, "L": 0.50},
    "IR": {"X": 1.00, "H": 1.50, "M": 1.00, "L": 0.50},
    "AR": {"X": 1.00, "H": 1.50, "M": 1.00, "L": 0.50},
}
PR_WEIGHTS = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
              "C": {"N": 0.85, "L": 0.68, "H": 0.50}}
BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
TEMPORAL_METRICS = ("E", "RL", "RC")
ENVIRONMENTAL_METRICS = ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS",
                         "MC", "MI", "MA")
ALLOWED = {
    "AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
    "C": "HLN", "I": "HLN", "A": "HLN",
    "E": "XHFPU", "RL": "XOTWU", "RC": "XCRU",
    "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
    "MC": "XHLN", "MI": "XHLN", "MA": "XHLN",
}
V40_METRICS = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
    "VC": "HLN", "VI": "HLN", "VA": "HLN",
    "SC": "HLN", "SI": "HLN", "SA": "HLN",
    "E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
    "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN",
    "MSC": "XHLN", "MSI": "XHLNS", "MSA": "XHLNS",
    "S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH",
    "U": "XClear,Green,Amber,Red",
}
V40_BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
SEVERITY_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"),
                  (0.1, "low"), (0.0, "none"))

# v3.1 Exploit Code Maturity to v4.0 Exploit Maturity.
V40_EXPLOIT_MATURITY = {"H": "A", "F": "A", "P": "P", "U": "U", "X": "X"}

_V40_TABLE = {}


class CvssError(ValueError):
    """Raised when a vector string is malformed or incomplete."""


def roundup(value):
    """Specification roundup: one decimal, integer arithmetic.

    CVSS v3.1 Appendix A defines this exactly because floating point rounding
    produced scores that differed between implementations by 0.1.
    """
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def severity(score):
    for floor, label in SEVERITY_BANDS:
        if score >= floor:
            return label
    return "none"


def parse(vector):
    """Parse a CVSS v3.0, v3.1 or v4.0 vector into a validated dictionary."""
    if not isinstance(vector, str) or not vector.strip():
        raise CvssError("empty CVSS vector")
    parts = [part for part in vector.strip().split("/") if part]
    if not parts:
        raise CvssError("malformed CVSS vector")
    prefix = parts[0]
    if prefix not in (V30_PREFIX, V31_PREFIX, V40_PREFIX):
        raise CvssError(f"unsupported CVSS version prefix: {prefix}")
    allowed = V40_METRICS if prefix == V40_PREFIX else ALLOWED
    metrics = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CvssError(f"malformed metric: {part}")
        key, value = part.split(":", 1)
        if key not in allowed:
            raise CvssError(f"unknown metric {key} for {prefix}")
        if key in metrics:
            raise CvssError(f"duplicate metric {key}")
        valid = allowed[key]
        if "," in valid:
            if value not in valid.split(","):
                raise CvssError(f"invalid value {value} for {key}")
        elif value not in valid:
            raise CvssError(f"invalid value {value} for {key}")
        metrics[key] = value
    required = V40_BASE if prefix == V40_PREFIX else BASE_METRICS
    missing = [key for key in required if key not in metrics]
    if missing:
        raise CvssError(f"{prefix}: missing base metrics: {', '.join(missing)}")
    metrics["_version"] = "4.0" if prefix == V40_PREFIX else prefix[-3:]
    return metrics


def nomenclature(metrics):
    """CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE: which groups were supplied.

    Reporting the nomenclature matters because a 'CVSS score' that silently
    includes environmental metrics is not comparable with one that does not.
    """
    if metrics["_version"] == "4.0":
        threat = metrics.get("E", "X") != "X"
        environmental = any(metrics.get(key, "X") != "X" for key in
                            ("CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR",
                             "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"))
    else:
        threat = any(metrics.get(key, "X") != "X" for key in TEMPORAL_METRICS)
        environmental = any(metrics.get(key, "X") != "X"
                            for key in ENVIRONMENTAL_METRICS)
    if threat and environmental:
        return "CVSS-BTE"
    if threat:
        return "CVSS-BT"
    if environmental:
        return "CVSS-BE"
    return "CVSS-B"


def _iss(confidentiality, integrity, availability):
    return 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))


def base_score(metrics):
    """CVSS v3.x Base score."""
    if metrics["_version"] == "4.0":
        return _v40_score(metrics)
    scope = metrics["S"]
    impact_sub = _iss(WEIGHTS["C"][metrics["C"]], WEIGHTS["I"][metrics["I"]],
                      WEIGHTS["A"][metrics["A"]])
    if scope == "U":
        impact = 6.42 * impact_sub
    else:
        impact = (7.52 * (impact_sub - 0.029)
                  - 3.25 * (impact_sub - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = (8.22 * WEIGHTS["AV"][metrics["AV"]]
                      * WEIGHTS["AC"][metrics["AC"]]
                      * PR_WEIGHTS[scope][metrics["PR"]]
                      * WEIGHTS["UI"][metrics["UI"]])
    if scope == "U":
        return roundup(min(impact + exploitability, 10))
    return roundup(min(1.08 * (impact + exploitability), 10))


def temporal_score(metrics):
    """CVSS v3.x Temporal score, called Threat in v4.0 terminology."""
    if metrics["_version"] == "4.0":
        return _v40_score(metrics)
    return roundup(base_score(metrics)
                   * WEIGHTS["E"][metrics.get("E", "X")]
                   * WEIGHTS["RL"][metrics.get("RL", "X")]
                   * WEIGHTS["RC"][metrics.get("RC", "X")])


def environmental_score(metrics):
    """CVSS v3.x Environmental score: the only score that knows your estate."""
    if metrics["_version"] == "4.0":
        return _v40_score(metrics)

    def modified(key, fallback):
        value = metrics.get(f"M{key}", "X")
        return metrics[fallback] if value == "X" else value

    scope = modified("S", "S")
    m_conf = WEIGHTS["C"][modified("C", "C")]
    m_integ = WEIGHTS["I"][modified("I", "I")]
    m_avail = WEIGHTS["A"][modified("A", "A")]
    requirement_c = WEIGHTS["CR"][metrics.get("CR", "X")]
    requirement_i = WEIGHTS["IR"][metrics.get("IR", "X")]
    requirement_a = WEIGHTS["AR"][metrics.get("AR", "X")]
    miss = min(1 - ((1 - m_conf * requirement_c)
                    * (1 - m_integ * requirement_i)
                    * (1 - m_avail * requirement_a)), 0.915)
    if scope == "U":
        impact = 6.42 * miss
    else:
        impact = (7.52 * (miss - 0.029)
                  - 3.25 * (miss * 0.9731 - 0.02) ** 13)
    if impact <= 0:
        return 0.0
    exploitability = (8.22 * WEIGHTS["AV"][modified("AV", "AV")]
                      * WEIGHTS["AC"][modified("AC", "AC")]
                      * PR_WEIGHTS[scope][modified("PR", "PR")]
                      * WEIGHTS["UI"][modified("UI", "UI")])
    if scope == "U":
        subtotal = roundup(min(impact + exploitability, 10))
    else:
        subtotal = roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(subtotal
                   * WEIGHTS["E"][metrics.get("E", "X")]
                   * WEIGHTS["RL"][metrics.get("RL", "X")]
                   * WEIGHTS["RC"][metrics.get("RC", "X")])


def load_v40_table(mapping):
    """Register FIRST's v4.0 MacroVector score table to enable v4.0 scoring."""
    if not isinstance(mapping, dict) or not mapping:
        raise CvssError("v4.0 score table must be a non-empty object")
    _V40_TABLE.clear()
    _V40_TABLE.update({str(key): float(value) for key, value in mapping.items()})
    return len(_V40_TABLE)


def _v40_macrovector(metrics):
    """Derive the v4.0 equivalence-class string (EQ1 to EQ6)."""
    get = lambda key, default="X": metrics.get(key, default)  # noqa: E731

    def modified(key):
        value = get(f"M{key}")
        return metrics.get(key, "X") if value == "X" else value

    av, ac, at = modified("AV"), modified("AC"), modified("AT")
    pr, ui = modified("PR"), modified("UI")
    vc, vi, va = modified("VC"), modified("VI"), modified("VA")
    sc, si, sa = modified("SC"), modified("SI"), modified("SA")
    exploit = get("E", "A")

    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and not (
            av == "N" and pr == "N" and ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"
    eq2 = "0" if (ac == "L" and at == "N") else "1"
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"
    subsequent = {"H": 2, "L": 1, "N": 0, "S": 3}
    if get("MSI") == "S" or get("MSA") == "S":
        eq4 = "0"
    elif subsequent.get(sc, 0) == 2 or subsequent.get(si, 0) == 2 or \
            subsequent.get(sa, 0) == 2:
        eq4 = "1"
    else:
        eq4 = "2"
    eq5 = {"A": "0", "P": "1", "U": "2", "X": "0"}[exploit]
    requirements = [get("CR", "H"), get("IR", "H"), get("AR", "H")]
    requirements = ["H" if value == "X" else value for value in requirements]
    if "H" in requirements and "L" not in requirements and \
            "M" not in requirements:
        eq6 = "0"
    elif "H" in requirements:
        eq6 = "0" if eq3 == "0" else "1"
    else:
        eq6 = "1"
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _v40_score(metrics):
    """Score a v4.0 vector, if the official MacroVector table was supplied."""
    if all(metrics.get(key, "N") == "N" for key in
           ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    if not _V40_TABLE:
        raise CvssError(
            "CVSS v4.0 scoring needs FIRST's MacroVector table; call "
            "load_v40_table() or rely on the SSVC decision instead")
    macrovector = _v40_macrovector(metrics)
    if macrovector not in _V40_TABLE:
        raise CvssError(f"MacroVector {macrovector} absent from the table")
    return round(_V40_TABLE[macrovector], 1)


def score(vector, prefer="environmental"):
    """Score a vector and report what was actually computed.

    Returns base, temporal and environmental values where they can be
    computed, the nomenclature, and the selected score. The caller is told
    which groups contributed instead of being handed a bare number.
    """
    metrics = parse(vector)
    result = {"vector": vector.strip(), "version": metrics["_version"],
              "nomenclature": nomenclature(metrics), "base": None,
              "temporal": None, "environmental": None, "score": None,
              "selected": prefer, "scored": False, "note": ""}
    try:
        result["base"] = base_score(metrics)
        result["temporal"] = temporal_score(metrics)
        result["environmental"] = environmental_score(metrics)
        chosen = {"base": result["base"], "temporal": result["temporal"],
                  "environmental": result["environmental"]}[prefer]
        result["score"] = chosen
        result["severity"] = severity(chosen)
        result["scored"] = True
    except CvssError as exc:
        result["note"] = str(exc)
        result["severity"] = "unknown"
    return result


def apply_requirements(vector, confidentiality="X", integrity="X",
                       availability="X", exploit_maturity=None):
    """Return the vector with environmental requirements attached.

    This is how a scanner's generic base score becomes a score about your
    estate: a 9.8 on a host whose availability requirement is low is not the
    same vulnerability as a 9.8 on the billing database.
    """
    metrics = parse(vector)
    keys = {"CR": confidentiality, "IR": integrity, "AR": availability}
    if exploit_maturity and metrics["_version"] == "4.0":
        # v4.0 renamed the metric to Exploit Maturity and changed its
        # enumeration: Attacked, Proof-of-Concept, Unreported. Appending a
        # v3.1 value to a v4.0 vector produces an invalid vector, so the
        # value is translated rather than copied.
        exploit_maturity = V40_EXPLOIT_MATURITY.get(exploit_maturity,
                                                    exploit_maturity)
    parts = [part for part in vector.strip().split("/") if part]
    existing = {part.split(":", 1)[0] for part in parts[1:]}
    for key, value in keys.items():
        if value != "X" and key not in existing:
            parts.append(f"{key}:{value}")
    if exploit_maturity and "E" not in existing:
        parts.append(f"E:{exploit_maturity}")
    rebuilt = "/".join(parts)
    parse(rebuilt)
    return rebuilt


CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def valid_cve(identifier):
    return bool(CVE_PATTERN.match(str(identifier).strip().upper()))
