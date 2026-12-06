"""Export the rule pack to Sigma 2.0 and to platform query languages.

Rules are authored once against the lab's canonical field contract and then
compiled out. Sigma is the portable target: base rules for single-event logic
and correlation rules for the aggregated types, using the vocabulary of the
Sigma correlation specification (event_count, value_count, temporal_ordered).

Two rule types have no Sigma equivalent today: sum aggregation and first_seen
baselines. The exporter does not pretend otherwise. It emits the base rule and
records the gap in the manifest, because a silent partial translation is how
detection coverage gets overstated.
"""
from __future__ import annotations

import hashlib
import re

from rules_lib import TACTIC_NAMES

LEVELS = {"informational": "informational", "low": "low", "medium": "medium",
          "high": "high", "critical": "critical"}
MODIFIERS = {"contains": "contains", "icontains": "contains",
             "startswith": "startswith", "endswith": "endswith",
             "regex": "re", "cidr": "cidr", "gt": "gt", "gte": "gte",
             "lt": "lt", "lte": "lte"}
NEEDS_QUOTES = re.compile(r"^$|^[\s&*?|<>=!%@`'\"-]|[:#]\s|^\d+$|^(true|false|null|yes|no|on|off)$",
                          re.IGNORECASE)
UNSUPPORTED = {"sum": "Sigma correlations have no sum aggregation",
               "first_seen": "Sigma has no first-seen baseline primitive"}


def derive_uuid(uuid, label):
    """Deterministically derive a distinct UUIDv4-shaped identifier.

    Sigma requires a unique id per document, and a base rule and its
    correlation are two documents. Derivation is a digest of the parent id and
    a label so the generated identifier is stable across runs and machines:
    Python's hash() is salted per process and must never reach an artifact.
    """
    digest = hashlib.sha256(f"{uuid}:{label}".encode()).hexdigest()
    variant = format((int(digest[16:18], 16) & 0x3F) | 0x80, "02x")
    return (f"{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-"
            f"{variant}{digest[18:20]}-{digest[20:32]}")


def _scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if NEEDS_QUOTES.search(text) or text != text.strip():
        return "'" + text.replace("'", "''") + "'"
    return text


def yaml_block(data, indent=0):
    """Minimal YAML emitter for the structures this exporter produces."""
    pad = " " * indent
    lines = []
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, dict) and value:
                lines.append(f"{pad}{key}:")
                lines.append(yaml_block(value, indent + 4))
            elif isinstance(value, list) and value:
                lines.append(f"{pad}{key}:")
                for item in value:
                    if isinstance(item, (dict, list)):
                        lines.append(f"{pad}    -")
                        lines.append(yaml_block(item, indent + 8))
                    else:
                        lines.append(f"{pad}    - {_scalar(item)}")
            elif isinstance(value, (dict, list)):
                lines.append(f"{pad}{key}: {{}}" if isinstance(value, dict)
                             else f"{pad}{key}: []")
            else:
                lines.append(f"{pad}{key}: {_scalar(value)}")
        return "\n".join(lines)
    if isinstance(data, list):
        for item in data:
            lines.append(f"{pad}- {_scalar(item)}")
        return "\n".join(lines)
    return f"{pad}{_scalar(data)}"


def tags(rule):
    labels = []
    for tactic in rule["attack"]["tactics"]:
        labels.append("attack." + TACTIC_NAMES[tactic].lower().replace(" ", "-"))
    for technique in rule["attack"]["techniques"]:
        labels.append("attack." + technique.lower())
    labels.append(f"detection.{rule['id'].lower()}")
    labels.append(f"confidence.{rule['confidence']}")
    return labels


def _predicate_entry(predicate):
    op, name, value = predicate["op"], predicate["field"], predicate.get("value")
    if op == "exists":
        return f"{name}|exists", True
    if op == "empty":
        return name, None
    if op in ("eq", "ieq", "in"):
        return name, value
    if op in MODIFIERS:
        return f"{name}|{MODIFIERS[op]}", value
    return name, value


def _selection_map(predicates):
    block, negated = {}, {}
    for predicate in predicates:
        if predicate["op"] in ("ne", "not_in"):
            key, value = predicate["field"], predicate.get("value")
            negated[key] = value
            continue
        key, value = _predicate_entry(predicate)
        if key in block:
            existing = block[key] if isinstance(block[key], list) else [block[key]]
            addition = value if isinstance(value, list) else [value]
            block[key] = existing + addition
        else:
            block[key] = value
    return block, negated


def base_rule(rule, suffix="", selection=None, title=None):
    """Build one Sigma base rule document."""
    block, negated = _selection_map(selection or rule["selection"])
    detection = {"selection": block}
    conditions = ["selection"]
    for index, (key, value) in enumerate(negated.items()):
        detection[f"filter_not_{index}"] = {key: value}
        conditions.append(f"not filter_not_{index}")
    for index, group in enumerate(rule.get("filters", [])):
        group_block, _ = _selection_map(group)
        detection[f"filter_{index}"] = group_block
        conditions.append(f"not filter_{index}")
    detection["condition"] = " and ".join(conditions)
    document = {
        "title": title or rule["title"],
        "id": rule["uuid"] if not suffix
              else derive_uuid(rule["uuid"], suffix),
        "name": f"{rule['id'].lower()}{suffix}",
        "status": "test" if rule["status"] == "experimental" else rule["status"],
        "description": rule["description"],
        "references": rule["references"],
        "author": rule["author"],
        "date": rule["date"],
        "logsource": rule["logsource"],
        "detection": detection,
        "falsepositives": rule["false_positives"],
        "level": LEVELS[rule["severity"]],
        "tags": tags(rule),
    }
    return document


def correlation_rule(rule):
    """Build the Sigma correlation document for an aggregated rule, if any."""
    if rule["type"] == "threshold":
        aggregate = rule["aggregate"]
        if aggregate["func"] == "sum":
            return None
        correlation = {
            "type": "event_count" if aggregate["func"] == "count"
            else "value_count",
            "rules": [rule["id"].lower()],
            "group-by": rule["group_by"],
            "timespan": _timespan(aggregate["window_seconds"]),
            "condition": ({"gte": aggregate["gte"]}
                          if aggregate["func"] == "count"
                          else {"field": aggregate["field"],
                                "gte": aggregate["gte"]}),
        }
    elif rule["type"] == "sequence":
        sequence = rule["sequence"]
        correlation = {
            "type": "temporal_ordered",
            "rules": [f"{rule['id'].lower()}_{stage['name']}"
                      for stage in sequence["stages"]],
            "group-by": sequence["join"],
            "timespan": _timespan(sequence["window_seconds"]),
            "condition": {"gte": len(sequence["stages"])},
        }
    else:
        return None
    return {"title": f"{rule['title']} (correlation)",
            "id": derive_uuid(rule["uuid"], "correlation"),
            "status": "test" if rule["status"] == "experimental"
            else rule["status"],
            "description": rule["description"],
            "correlation": correlation,
            "level": LEVELS[rule["severity"]],
            "tags": tags(rule)}


def _timespan(seconds):
    if seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def to_sigma(rule):
    """Render one rule as a Sigma document set and report any translation gap."""
    documents = []
    if rule["type"] == "sequence":
        for stage in rule["sequence"]["stages"]:
            selection = list(rule["selection"]) + list(stage["selection"])
            documents.append(base_rule(
                rule, suffix=f"_{stage['name']}", selection=selection,
                title=f"{rule['title']} - {stage['name'].replace('_', ' ')}"))
    else:
        documents.append(base_rule(rule))
    correlation = correlation_rule(rule)
    if correlation:
        documents.append(correlation)
    gap = ""
    if rule["type"] == "first_seen":
        gap = UNSUPPORTED["first_seen"]
    elif rule["type"] == "threshold" and rule["aggregate"]["func"] == "sum":
        gap = UNSUPPORTED["sum"]
    text = "\n---\n".join(yaml_block(document) for document in documents)
    return text + "\n", gap


def export(rules):
    """Return {filename: yaml} plus a manifest describing translation fidelity."""
    files, manifest = {}, []
    for rule in rules:
        text, gap = to_sigma(rule)
        name = f"{rule['id'].lower()}.yml"
        header = (f"# Generated from {rule['_file']} by sigma_export.py\n"
                  f"# Field names follow the lab canonical contract; see "
                  f"docs/ocsf-mapping.md\n")
        if gap:
            header += (f"# Partial translation: {gap}. The correlation stays in "
                       f"the lab engine.\n")
        files[name] = header + text
        manifest.append({"rule_id": rule["id"], "file": name,
                         "type": rule["type"],
                         "sigma_complete": not gap,
                         "limitation": gap})
    return files, manifest


# --- platform query generation ---------------------------------------------

KQL_OPS = {"eq": "==", "ieq": "=~", "ne": "!=", "gt": ">", "gte": ">=",
           "lt": "<", "lte": "<="}


def _kql_literal(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return '"' + str(value).replace('"', '\\"') + '"'


def _kql_predicate(predicate):
    name = predicate["field"].replace(".", "_")
    op, value = predicate["op"], predicate.get("value")
    values = value if isinstance(value, list) else [value]
    if op in KQL_OPS and len(values) == 1:
        return f'{name} {KQL_OPS[op]} {_kql_literal(values[0])}'
    if op in ("eq", "in", "ieq"):
        return f'{name} in ({", ".join(_kql_literal(v) for v in values)})'
    if op == "not_in":
        return f'{name} !in ({", ".join(_kql_literal(v) for v in values)})'
    if op in ("contains", "icontains"):
        return " or ".join(f'{name} contains {_kql_literal(v)}' for v in values)
    if op == "startswith":
        return " or ".join(f'{name} startswith {_kql_literal(v)}' for v in values)
    if op == "endswith":
        return " or ".join(f'{name} endswith {_kql_literal(v)}' for v in values)
    if op == "regex":
        return " or ".join(f'{name} matches regex {_kql_literal(v)}' for v in values)
    if op == "cidr":
        return " or ".join(f'ipv4_is_in_range({name}, {_kql_literal(v)})'
                           for v in values)
    if op == "exists":
        return f'isnotempty({name})'
    if op == "empty":
        return f'isempty({name})'
    raise ValueError(f"operator {op} has no KQL form")


def to_kql(rule, table="OcsfEvents"):
    """Generate a Microsoft Sentinel / Defender KQL query.

    The query runs against a normalized table whose columns are the canonical
    fields with dots replaced by underscores. Point `table` at the deployment's
    own normalized view rather than editing the generated query.
    """
    clauses = [f"({_kql_predicate(p)})" for p in rule["selection"]]
    query = [f"{table}", f"| where {' and '.join(clauses)}"]
    for group in rule.get("filters", []):
        inner = " and ".join(f"({_kql_predicate(p)})" for p in group)
        query.append(f"| where not({inner})")
    if rule["type"] == "threshold":
        aggregate = rule["aggregate"]
        keys = ", ".join(f.replace(".", "_") for f in rule["group_by"])
        bin_size = _timespan(aggregate["window_seconds"])
        if aggregate["func"] == "count":
            measure = "Observed = count()"
        elif aggregate["func"] == "distinct":
            measure = f'Observed = dcount({aggregate["field"].replace(".", "_")})'
        else:
            measure = f'Observed = sum({aggregate["field"].replace(".", "_")})'
        query.append(f"| summarize {measure}, FirstSeen = min(time), "
                     f"LastSeen = max(time) by {keys}, "
                     f"bin(time, {bin_size})")
        query.append(f"| where Observed >= {aggregate['gte']}")
    query.append(f'| extend RuleId = "{rule["id"]}", Severity = '
                 f'"{rule["severity"]}", Technique = '
                 f'"{",".join(rule["attack"]["techniques"])}"')
    return "\n".join(query) + "\n"


def to_spl(rule, index="security"):
    """Generate a Splunk SPL search for match and threshold rules."""
    terms = []
    for predicate in rule["selection"]:
        name, op, value = predicate["field"], predicate["op"], predicate.get("value")
        values = value if isinstance(value, list) else [value]
        if op in ("eq", "ieq", "in"):
            terms.append("(" + " OR ".join(f'{name}="{v}"' for v in values) + ")")
        elif op in ("contains", "icontains"):
            terms.append("(" + " OR ".join(f'{name}="*{v}*"' for v in values) + ")")
        elif op == "startswith":
            terms.append("(" + " OR ".join(f'{name}="{v}*"' for v in values) + ")")
        elif op == "endswith":
            terms.append("(" + " OR ".join(f'{name}="*{v}"' for v in values) + ")")
        elif op == "regex":
            alternation = "|".join(f"(?:{v})" for v in values)
            terms.append("| regex " + name + '="' + alternation + '"')
        elif op in ("gt", "gte", "lt", "lte"):
            symbol = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
            terms.append(f"{name}{symbol}{values[0]}")
        elif op == "exists":
            terms.append(f"{name}=*")
        elif op == "empty":
            terms.append(f"NOT {name}=*")
        elif op == "not_in":
            terms.append("NOT (" + " OR ".join(f'{name}="{v}"' for v in values) + ")")
        elif op == "cidr":
            terms.append("(" + " OR ".join(f'{name}="{v}"' for v in values) + ")")
    search = [f"index={index}"] + [t for t in terms if not t.startswith("|")]
    pipes = [t for t in terms if t.startswith("|")]
    query = ["search " + " ".join(search)] + pipes
    if rule["type"] == "threshold":
        aggregate = rule["aggregate"]
        keys = " ".join(rule["group_by"])
        if aggregate["func"] == "count":
            measure = "count as observed"
        elif aggregate["func"] == "distinct":
            measure = f'dc({aggregate["field"]}) as observed'
        else:
            measure = f'sum({aggregate["field"]}) as observed'
        span = _timespan(aggregate["window_seconds"])
        query.append(f"| bin _time span={span}")
        query.append(f"| stats {measure}, min(_time) as first_seen, "
                     f"max(_time) as last_seen by _time {keys}")
        query.append(f"| where observed >= {aggregate['gte']}")
    query.append(f'| eval rule_id="{rule["id"]}", severity="{rule["severity"]}"')
    return "\n".join(query) + "\n"
