"""Detection rule loading, validation and evaluation.

Rules are data, not code: every detection is a JSON document carrying its own
metadata, ATT&CK mapping, response guidance and — mandatory — its positive and
negative fixtures. A rule without fixtures cannot be loaded, which is what
separates detection-as-code from rules that merely live in Git.

Four rule types cover the behaviour this lab needs, deliberately named after
the Sigma correlation vocabulary so the export stays faithful:

    match        one qualifying event is sufficient evidence
    threshold    count, distinct value count or sum over a sliding window
    sequence     ordered stages that must occur within one window
    first_seen   a value absent from the learning period of the dataset
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

SEVERITIES = {"informational": 10, "low": 25, "medium": 50,
              "high": 75, "critical": 90}
CONFIDENCE = {"low": 0.70, "medium": 0.85, "high": 1.00}
STATUSES = ("experimental", "test", "stable", "deprecated")
TYPES = ("match", "threshold", "sequence", "first_seen")
FUNCS = ("count", "distinct", "sum")
OPS = ("eq", "ieq", "ne", "in", "not_in", "contains", "icontains",
       "startswith", "endswith", "regex", "cidr", "gt", "gte", "lt", "lte",
       "exists", "empty")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC = re.compile(r"^TA\d{4}$")
RULE_ID = re.compile(r"^DET-\d{4}$")
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-"
                   r"[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

# ATT&CK v19 Enterprise tactics, in kill-chain order. v19 (28 April 2026)
# retired Defense Evasion and split it into Stealth, which inherited TA0005,
# and Defense Impairment, a net-new TA0112. Content still mapped to the old
# tactic points at revoked identifiers, so the split is modelled here rather
# than papered over.
TACTICS = [
    ("TA0043", "Reconnaissance"), ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"), ("TA0002", "Execution"),
    ("TA0003", "Persistence"), ("TA0004", "Privilege Escalation"),
    ("TA0005", "Stealth"), ("TA0112", "Defense Impairment"),
    ("TA0006", "Credential Access"), ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"), ("TA0009", "Collection"),
    ("TA0011", "Command and Control"), ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

# Identifiers retired by ATT&CK v19. A rule may record one in attack.revoked
# for traceability, but never in attack.techniques: that is how a coverage
# heatmap ends up green against a technique that no longer exists.
REVOKED = {
    "T1562": "retired in ATT&CK v19; elevated to the Defense Impairment "
             "tactic (TA0112)",
    "T1562.001": "retired in ATT&CK v19; map the behaviour to Defense "
                 "Impairment (TA0112)",
    "T1562.002": "retired in ATT&CK v19; map the behaviour to Defense "
                 "Impairment (TA0112)",
    "T1562.004": "retired in ATT&CK v19; map the behaviour to Defense "
                 "Impairment (TA0112)",
    "T1562.006": "retired in ATT&CK v19; map the behaviour to Defense "
                 "Impairment (TA0112)",
    "T1562.008": "retired in ATT&CK v19; map the behaviour to Defense "
                 "Impairment (TA0112)",
}
ATTACK_RELEASE = "v19"
TACTIC_NAMES = dict(TACTICS)
TACTIC_ORDER = {uid: index for index, (uid, _) in enumerate(TACTICS)}


class RuleError(ValueError):
    """Raised when a rule document is malformed or incomplete."""


def field(event, path, default=""):
    """Resolve a canonical field. The contract is flat and dotted by design."""
    if path in event:
        return event[path]
    cursor = event
    for part in path.split("."):
        if not isinstance(cursor, dict) or part not in cursor:
            return default
        cursor = cursor[part]
    return cursor


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise RuleError("numeric comparison on non-numeric value")
    try:
        return float(value)
    except ValueError as exc:
        raise RuleError(f"numeric comparison on {value!r}") from exc


def test_predicate(event, predicate):
    """Evaluate one predicate against one event."""
    op = predicate["op"]
    actual = field(event, predicate["field"])
    expected = predicate.get("value")
    if op == "exists":
        return actual not in ("", 0, None)
    if op == "empty":
        return actual in ("", 0, None)
    if op == "eq":
        return any(actual == item for item in _as_list(expected))
    if op == "ieq":
        return any(str(actual).lower() == str(item).lower()
                   for item in _as_list(expected))
    if op == "ne":
        return all(actual != item for item in _as_list(expected))
    if op == "in":
        return actual in _as_list(expected)
    if op == "not_in":
        return actual not in _as_list(expected)
    if op == "contains":
        return any(str(item) in str(actual) for item in _as_list(expected))
    if op == "icontains":
        return any(str(item).lower() in str(actual).lower()
                   for item in _as_list(expected))
    if op == "startswith":
        return any(str(actual).startswith(str(item)) for item in _as_list(expected))
    if op == "endswith":
        return any(str(actual).endswith(str(item)) for item in _as_list(expected))
    if op == "regex":
        return any(re.search(str(item), str(actual)) for item in _as_list(expected))
    if op == "cidr":
        if not actual:
            return False
        try:
            address = ipaddress.ip_address(str(actual))
        except ValueError:
            return False
        for item in _as_list(expected):
            network = ipaddress.ip_network(str(item), strict=False)
            if address.version == network.version and address in network:
                return True
        return False
    if op == "gt":
        return _number(actual) > _number(expected)
    if op == "gte":
        return _number(actual) >= _number(expected)
    if op == "lt":
        return _number(actual) < _number(expected)
    if op == "lte":
        return _number(actual) <= _number(expected)
    raise RuleError(f"unsupported operator: {op}")


def selects(event, selection, filters=()):
    """A selection is a conjunction; filters subtract from it."""
    if not all(test_predicate(event, p) for p in selection):
        return False
    return not any(all(test_predicate(event, p) for p in group)
                   for group in filters)


def group_key(event, fields):
    return tuple(str(field(event, name)) for name in fields)


def _validate_predicates(predicates, where):
    if not isinstance(predicates, list) or not predicates:
        raise RuleError(f"{where}: non-empty predicate list required")
    for predicate in predicates:
        if not isinstance(predicate, dict):
            raise RuleError(f"{where}: predicate object required")
        if set(predicate) - {"field", "op", "value"}:
            raise RuleError(f"{where}: unexpected predicate keys")
        if not isinstance(predicate.get("field"), str) or not predicate["field"]:
            raise RuleError(f"{where}: predicate field required")
        if predicate.get("op") not in OPS:
            raise RuleError(f"{where}: unsupported operator "
                            f"{predicate.get('op')!r}")
        if predicate["op"] not in ("exists", "empty") and "value" not in predicate:
            raise RuleError(f"{where}: operator {predicate['op']} needs a value")
        if predicate["op"] == "regex":
            for pattern in _as_list(predicate["value"]):
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    raise RuleError(f"{where}: invalid regex: {exc}") from exc
        if predicate["op"] == "cidr":
            for network in _as_list(predicate["value"]):
                try:
                    ipaddress.ip_network(str(network), strict=False)
                except ValueError as exc:
                    raise RuleError(f"{where}: invalid network: {exc}") from exc


def validate_rule(rule):
    """Validate one rule document. Raises RuleError with a precise reason."""
    required = ("id", "uuid", "title", "description", "status", "author",
                "date", "severity", "confidence", "logsource", "attack",
                "type", "selection", "response", "false_positives",
                "references", "tests")
    missing = [key for key in required if key not in rule]
    if missing:
        raise RuleError(f"missing keys: {', '.join(missing)}")
    if not RULE_ID.match(rule["id"]):
        raise RuleError(f"{rule['id']}: identifier must match DET-0000")
    where = rule["id"]
    if not UUID4.match(str(rule["uuid"])):
        raise RuleError(f"{where}: uuid must be a lowercase UUIDv4")
    if rule["status"] not in STATUSES:
        raise RuleError(f"{where}: status must be one of {STATUSES}")
    if rule["severity"] not in SEVERITIES:
        raise RuleError(f"{where}: unknown severity")
    if rule["confidence"] not in CONFIDENCE:
        raise RuleError(f"{where}: unknown confidence")
    if rule["type"] not in TYPES:
        raise RuleError(f"{where}: unknown rule type")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(rule["date"])):
        raise RuleError(f"{where}: date must be ISO-8601")
    attack = rule["attack"]
    if not isinstance(attack, dict) or not attack.get("tactics") \
            or not attack.get("techniques"):
        raise RuleError(f"{where}: attack.tactics and attack.techniques required")
    for tactic in attack["tactics"]:
        if not TACTIC.match(tactic) or tactic not in TACTIC_NAMES:
            raise RuleError(f"{where}: unknown ATT&CK tactic {tactic}")
    for technique in attack["techniques"]:
        if not TECHNIQUE.match(technique):
            raise RuleError(f"{where}: malformed ATT&CK technique {technique}")
        if technique in REVOKED:
            raise RuleError(f"{where}: {technique} was {REVOKED[technique]}")
    for technique in attack.get("revoked", []):
        if technique not in REVOKED:
            raise RuleError(f"{where}: {technique} is not a known revoked "
                            f"identifier; remove it from attack.revoked")
    if not isinstance(rule["logsource"], dict) or not rule["logsource"]:
        raise RuleError(f"{where}: logsource required")
    _validate_predicates(rule["selection"], where)
    for index, group in enumerate(rule.get("filters", [])):
        _validate_predicates(group, f"{where}: filters[{index}]")
    if not isinstance(rule["response"], dict) or \
            not rule["response"].get("triage"):
        raise RuleError(f"{where}: response.triage required")
    if rule["type"] in ("threshold", "first_seen") and not rule.get("group_by"):
        raise RuleError(f"{where}: group_by required for {rule['type']}")
    if rule["type"] == "threshold":
        aggregate = rule.get("aggregate")
        if not isinstance(aggregate, dict):
            raise RuleError(f"{where}: aggregate required")
        if aggregate.get("func") not in FUNCS:
            raise RuleError(f"{where}: aggregate.func must be one of {FUNCS}")
        if aggregate["func"] in ("distinct", "sum") and not aggregate.get("field"):
            raise RuleError(f"{where}: aggregate.field required for "
                            f"{aggregate['func']}")
        if not isinstance(aggregate.get("gte"), (int, float)) or \
                aggregate["gte"] <= 0:
            raise RuleError(f"{where}: aggregate.gte must be positive")
        if not isinstance(aggregate.get("window_seconds"), int) or \
                aggregate["window_seconds"] <= 0:
            raise RuleError(f"{where}: aggregate.window_seconds must be positive")
    if rule["type"] == "sequence":
        sequence = rule.get("sequence")
        if not isinstance(sequence, dict) or len(sequence.get("stages", [])) < 2:
            raise RuleError(f"{where}: sequence needs at least two stages")
        if not isinstance(sequence.get("window_seconds"), int) or \
                sequence["window_seconds"] <= 0:
            raise RuleError(f"{where}: sequence.window_seconds must be positive")
        if not sequence.get("join"):
            raise RuleError(f"{where}: sequence.join required")
        for index, stage in enumerate(sequence["stages"]):
            if not stage.get("name"):
                raise RuleError(f"{where}: stage {index} needs a name")
            _validate_predicates(stage.get("selection", []),
                                 f"{where}: stage {stage.get('name')}")
            if not isinstance(stage.get("min_count", 1), int) or \
                    stage.get("min_count", 1) < 1:
                raise RuleError(f"{where}: stage min_count must be >= 1")
    if rule["type"] == "first_seen":
        baseline = rule.get("baseline")
        if not isinstance(baseline, dict) or not baseline.get("field"):
            raise RuleError(f"{where}: baseline.field required")
        if not isinstance(baseline.get("learn_seconds"), int) or \
                baseline["learn_seconds"] <= 0:
            raise RuleError(f"{where}: baseline.learn_seconds must be positive")
    tests = rule["tests"]
    if not isinstance(tests, dict):
        raise RuleError(f"{where}: tests object required")
    for kind in ("true_positive", "true_negative"):
        cases = tests.get(kind)
        if not isinstance(cases, list) or not cases:
            raise RuleError(f"{where}: at least one {kind} fixture required")
        for case in cases:
            if not isinstance(case, list) or not case:
                raise RuleError(f"{where}: {kind} fixture must be an event list")
    return rule


def load_rules(directory):
    """Load every rule in a directory, validated and ordered by identifier."""
    directory = Path(directory)
    paths = sorted(directory.glob("*.json"))
    if not paths:
        raise RuleError(f"no rules found in {directory}")
    rules, seen = [], {}
    for path in paths:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RuleError(f"{path.name}: invalid JSON: {exc}") from exc
        rule = validate_rule(document)
        for key in ("id", "uuid"):
            if rule[key] in seen.get(key, ()):
                raise RuleError(f"duplicate {key}: {rule[key]}")
            seen.setdefault(key, set()).add(rule[key])
        rule["_file"] = path.name
        rules.append(rule)
    rules.sort(key=lambda r: r["id"])
    return rules


def _window(events, size_ms):
    """Yield non-overlapping windows of events as (window, remaining_index)."""
    start = 0
    while start < len(events):
        end = start
        while end + 1 < len(events) and \
                events[end + 1]["time"] - events[start]["time"] <= size_ms:
            end += 1
        yield events[start:end + 1], end + 1
        start = end + 1


def _hit(rule, key, events, detail):
    return {"rule": rule, "key": key, "events": events, "detail": detail}


def evaluate(rule, events):
    """Return raw hits for one rule. Scoring and enrichment happen later."""
    kind = rule["type"]
    selection, filters = rule["selection"], rule.get("filters", [])
    matched = [e for e in events if selects(e, selection, filters)]

    if kind == "match":
        keys = rule.get("group_by") or ["host.name"]
        return [_hit(rule, group_key(event, keys), [event], {})
                for event in matched]

    if kind == "threshold":
        aggregate = rule["aggregate"]
        size = aggregate["window_seconds"] * 1000
        groups = {}
        for event in matched:
            groups.setdefault(group_key(event, rule["group_by"]), []).append(event)
        hits = []
        for key in sorted(groups):
            for window, _ in _window(groups[key], size):
                if aggregate["func"] == "count":
                    observed = len(window)
                elif aggregate["func"] == "distinct":
                    observed = len({str(field(e, aggregate["field"]))
                                    for e in window})
                else:
                    observed = sum(_number(field(e, aggregate["field"]) or 0)
                                   for e in window)
                if observed >= aggregate["gte"]:
                    hits.append(_hit(rule, key, window, {
                        "aggregate": aggregate["func"],
                        "observed": round(observed, 2),
                        "threshold": aggregate["gte"],
                        "window_seconds": aggregate["window_seconds"]}))
        return hits

    if kind == "sequence":
        sequence = rule["sequence"]
        size = sequence["window_seconds"] * 1000
        groups = {}
        for event in events:
            if not selects(event, selection, filters):
                continue
            groups.setdefault(group_key(event, sequence["join"]), []).append(event)
        hits = []
        for key in sorted(groups):
            stream = groups[key]
            cursor, chosen, complete = 0, [], True
            for stage in sequence["stages"]:
                need = stage.get("min_count", 1)
                staged = [e for e in stream[cursor:]
                          if selects(e, stage["selection"])]
                if len(staged) < need:
                    complete = False
                    break
                taken = staged[:need]
                chosen += taken
                cursor = stream.index(taken[-1]) + 1
            if complete and chosen and \
                    chosen[-1]["time"] - chosen[0]["time"] <= size:
                hits.append(_hit(rule, key, chosen, {
                    "stages": [s["name"] for s in sequence["stages"]],
                    "span_seconds": (chosen[-1]["time"] - chosen[0]["time"]) // 1000,
                    "window_seconds": sequence["window_seconds"]}))
        return hits

    baseline = rule["baseline"]
    if not matched:
        return []
    learn_until = matched[0]["time"] + baseline["learn_seconds"] * 1000
    known, hits = set(), []
    for event in matched:
        key = group_key(event, rule["group_by"])
        value = str(field(event, baseline["field"]))
        if event["time"] <= learn_until:
            known.add((key, value))
            continue
        if (key, value) in known:
            continue
        known.add((key, value))
        hits.append(_hit(rule, key, [event], {
            "field": baseline["field"], "value": value,
            "learn_seconds": baseline["learn_seconds"]}))
    return hits


def self_test(rules):
    """Run every rule against its own fixtures. Returns a result per case."""
    results = []
    for rule in rules:
        for kind, expectation in (("true_positive", True), ("true_negative", False)):
            for index, case in enumerate(rule["tests"][kind], 1):
                events = sorted(case, key=lambda e: e.get("time", 0))
                try:
                    fired = bool(evaluate(rule, events))
                    error = ""
                except (RuleError, KeyError, TypeError, ValueError) as exc:
                    fired, error = False, str(exc)
                results.append({
                    "rule_id": rule["id"], "kind": kind, "case": index,
                    "expected": expectation, "fired": fired,
                    "passed": error == "" and fired is expectation,
                    "error": error})
    return results
