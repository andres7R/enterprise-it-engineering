"""Threat Detection Lab — offline detection pipeline with live delivery.

    normalize -> evaluate -> score -> suppress -> correlate -> report -> ship

Everything before the last step is pure and offline: the same inputs always
produce the same findings, which is what makes the pack testable in CI. Only
the last step talks to the network, only when --send is passed, and never
during tests.

Usage:
    python detection_engine.py validate --rules rules
    python detection_engine.py test --rules rules
    python detection_engine.py run --linux-auth examples/auth.log \\
        --web-access examples/access.log --windows-security examples/windows.jsonl \\
        --firewall examples/firewall.jsonl --assets examples/assets.json \\
        --suppressions examples/suppressions.json --output reports
    python detection_engine.py export --format sigma --output build/sigma
    python detection_engine.py coverage --output reports

Exit codes: 0 clean, 1 input or delivery error, 2 findings above threshold.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import attack_coverage
import integrations
import normalizers
import ocsf
import rules_lib
import sigma_export

VERSION = "1.0.0"
SOURCES = ("linux_auth", "web_access", "windows_security", "firewall")
CSV_FIELDS = ["finding_uid", "rule_id", "title", "severity", "confidence",
              "risk_score", "host", "criticality", "exposure", "user",
              "src_ip", "event_count", "first_seen", "last_seen", "tactics",
              "techniques", "runbook", "automation", "status"]
MAX_INPUT_BYTES = 64 * 1024 * 1024


def _read_json(path, default=None):
    if path is None:
        return default
    path = Path(path)
    if not path.exists():
        raise ValueError(f"{path}: file not found")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"{path}: exceeds the {MAX_INPUT_BYTES} byte input guard")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc


def _run_uid(sources, rules):
    digest = hashlib.sha256()
    for name in sorted(sources):
        digest.update(name.encode())
        digest.update(Path(sources[name]).read_bytes())
    for rule in rules:
        digest.update(rule["uuid"].encode())
    return digest.hexdigest()[:32]


def _csv_row(record):
    unmapped = record["unmapped"]
    tactics = sorted({tactic["uid"] for attack in record["attacks"]
                      for tactic in attack["tactics"]})
    return {
        "finding_uid": record["finding_info"]["uid"],
        "rule_id": unmapped["rule_id"],
        "title": record["finding_info"]["title"],
        "severity": record["severity"], "confidence": record["confidence"],
        "risk_score": record["risk_score"],
        "host": record["device"]["hostname"],
        "criticality": record["device"]["risk_level"],
        "exposure": record["device"]["zone"],
        "user": record["actor"]["user"]["name"],
        "src_ip": record["src_endpoint"]["ip"],
        "event_count": record["count"],
        "first_seen": unmapped["first_seen"], "last_seen": unmapped["last_seen"],
        "tactics": ";".join(tactics),
        "techniques": ";".join(attack["technique"]["uid"]
                               for attack in record["attacks"]),
        "runbook": unmapped["runbook"], "automation": unmapped["automation"],
        "status": record["status"],
    }


def write_csv(path, records):
    """Write findings as CSV with spreadsheet formula injection neutralized."""
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for record in records:
            row = _csv_row(record)
            for key, value in row.items():
                if isinstance(value, str) and value.startswith(
                        ("=", "+", "-", "@", "\t", "\r", "\n")):
                    row[key] = "'" + value
            writer.writerow(row)


def soc_report(summary, findings, incidents, suppressed, expired, rules):
    """Render the analyst-facing report."""
    lines = [
        "# SOC detection report",
        "",
        f"Run `{summary['run_uid'][:12]}` · generated {summary['generated']} · "
        f"engine {VERSION} · OCSF {ocsf.OCSF_VERSION} · "
        f"ATT&CK v{ocsf.ATTACK_VERSION}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Events normalized | {summary['events']} |",
        f"| Rules evaluated | {summary['rules']} |",
        f"| Findings | {len(findings)} |",
        f"| Suppressed findings | {len(suppressed)} |",
        f"| Incidents | {len(incidents)} |",
        f"| Highest incident risk | {summary['peak_risk']} |",
        f"| Alerts (severity high or above) | {summary['alerts']} |",
        "",
    ]
    if expired:
        lines += [
            "## Expired suppressions",
            "",
            "These entries no longer apply and were ignored. An expired "
            "suppression is a control failure, not a housekeeping note: the "
            "exception outlived its approval.",
            "",
            "| Suppression | Expired | Approved by | Reason |",
            "|---|---|---|---|",
        ]
        lines += [f"| {entry['id']} | {entry['expires']} | "
                  f"{entry['approved_by']} | {entry['reason']} |"
                  for entry in expired]
        lines.append("")
    lines += ["## Incidents", ""]
    if not incidents:
        lines += ["No findings survived suppression in this run.", ""]
    for incident in incidents:
        chain = " → ".join(tactic["name"] for tactic in incident["kill_chain"])
        lines += [
            f"### {incident['incident_id']} · risk {incident['risk_score']} · "
            f"{incident['severity']}",
            "",
            f"- Entity: `{incident['entity']}`",
            f"- Hosts: {', '.join(incident['hosts']) or 'not identified'}",
            f"- Accounts: {', '.join(incident['users']) or 'not identified'}",
            f"- Window: {incident['first_seen']} to {incident['last_seen']}",
            f"- Kill chain: {chain}",
            f"- Techniques: {', '.join(incident['techniques'])}",
            f"- Runbooks: {', '.join(incident['runbooks']) or 'none mapped'}",
            "",
            "| Time | Rule | Finding | Risk |",
            "|---|---|---|---:|",
        ]
        lines += [f"| {step['ts']} | {step['rule_id']} | {step['title']} | "
                  f"{step['risk_score']} |" for step in incident["timeline"]]
        lines.append("")
    top = findings[:10]
    if top:
        lines += ["## Highest risk findings", "",
                  "| Risk | Rule | Finding | Host | Entity | Triage |",
                  "|---:|---|---|---|---|---|"]
        for record in top:
            triage = record["unmapped"]["triage"].replace("\n", " ")
            lines.append(
                f"| {record['risk_score']} | {record['unmapped']['rule_id']} | "
                f"{record['finding_info']['title']} | "
                f"{record['device']['hostname'] or 'n/a'} | "
                f"{record['unmapped']['entity']['src_ip'] or 'n/a'} | {triage} |")
        lines.append("")
    coverage = attack_coverage.summary(rules)
    lines += [
        "## Coverage context",
        "",
        f"The pack covers {coverage['techniques']} techniques across "
        f"{coverage['tactics_covered']} of {coverage['tactics_total']} ATT&CK "
        f"v{coverage['attack_version']} tactics. Uncovered tactics: "
        f"{', '.join(coverage['gaps']) or 'none'}. These are blind spots in "
        "this run, not evidence of their absence in the environment.",
        "",
        "## Scope and limitations",
        "",
        "Synthetic telemetry from an authorized laboratory. Findings are "
        "analyst input, not verdicts: scoring is deterministic and documented "
        "in docs/architecture.md, and every rule carries its known false "
        "positives. Baseline detections learn from the dataset window only, so "
        "a short window makes everything look new.",
        "",
    ]
    return "\n".join(lines)


def command_run(args):
    rules = rules_lib.load_rules(args.rules)
    sources = {}
    for name in SOURCES:
        value = getattr(args, name)
        if value:
            path = Path(value)
            if not path.exists():
                raise ValueError(f"{path}: file not found")
            if path.stat().st_size > MAX_INPUT_BYTES:
                raise ValueError(f"{path}: exceeds the input guard")
            sources[name] = path
    if not sources:
        raise ValueError("at least one telemetry source is required")
    events = normalizers.normalize(sources, year=args.year,
                                   web_host=args.web_host)
    if not events:
        raise ValueError("no events were normalized from the supplied sources")
    assets = _read_json(args.assets, {}) or {}
    if not isinstance(assets, dict):
        raise ValueError("asset inventory must be an object keyed by hostname")
    register = _read_json(args.suppressions, []) or []
    today = date.fromisoformat(args.today) if args.today else date.today()
    active, expired = ocsf.validate_suppressions(register, today)

    hits = []
    for rule in rules:
        hits += rules_lib.evaluate(rule, events)
    run_uid = _run_uid({k: str(v) for k, v in sources.items()}, rules)
    findings, suppressed = ocsf.build_findings(hits, assets, active, run_uid)
    findings = [f for f in findings if f["risk_score"] >= args.min_risk]
    incidents = ocsf.build_incidents(findings, args.incident_window)

    summary = {
        "run_uid": run_uid, "engine_version": VERSION,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ocsf_version": ocsf.OCSF_VERSION,
        "attack_version": ocsf.ATTACK_VERSION,
        "sources": sorted(sources), "events": len(events),
        "rules": len(rules), "hits": len(hits),
        "findings": len(findings), "suppressed": len(suppressed),
        "expired_suppressions": [entry["id"] for entry in expired],
        "incidents": len(incidents),
        "alerts": sum(1 for f in findings if f["is_alert"]),
        "peak_risk": max((i["risk_score"] for i in incidents), default=0),
        "by_severity": {level: sum(1 for f in findings
                                   if f["severity"].lower() == level)
                        for level in ("critical", "high", "medium", "low",
                                      "informational")},
        "min_risk": args.min_risk,
    }

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    artifacts = {
        "findings.ocsf.ndjson": ocsf.ndjson(findings),
        "suppressed.ocsf.ndjson": ocsf.ndjson(suppressed),
        "incidents.json": json.dumps(incidents, indent=2, ensure_ascii=False) + "\n",
        "run-summary.json": json.dumps(summary, indent=2) + "\n",
        "soc-report.md": soc_report(summary, findings, incidents, suppressed,
                                    expired, rules),
        "attack-coverage.md": attack_coverage.markdown(rules),
        "attack-navigator-layer.json": json.dumps(
            attack_coverage.navigator_layer(rules), indent=2) + "\n",
    }
    for name, content in artifacts.items():
        target = output / name
        if target.exists() and not args.overwrite:
            raise ValueError(f"{target}: report already exists; pass --overwrite")
        target.write_text(content, encoding="utf-8")
    csv_path = output / "findings.csv"
    if csv_path.exists():
        if not args.overwrite:
            raise ValueError(f"{csv_path}: report already exists")
        csv_path.unlink()
    write_csv(csv_path, findings)

    delivery = []
    if args.integrations:
        config = _read_json(args.integrations, {}) or {}
        dispatcher = integrations.Dispatcher(config, send=args.send,
                                             timeout=args.timeout)
        dispatcher.ship_findings(findings)
        dispatcher.notify(incidents, findings, run_uid)
        if args.open_cases:
            dispatcher.open_cases(incidents)
        delivery = dispatcher.log
        (output / "delivery-log.json").write_text(
            json.dumps({"mode": "send" if args.send else "dry-run",
                        "warnings": dispatcher.warnings,
                        "deliveries": delivery}, indent=2) + "\n",
            encoding="utf-8")
        errors = [entry for entry in delivery if entry.get("status") == "error"]
        if errors and args.send:
            print(json.dumps({"delivery_errors": errors}, indent=2),
                  file=sys.stderr)
            return 1

    print(json.dumps({k: summary[k] for k in
                      ("run_uid", "events", "findings", "incidents", "alerts",
                       "peak_risk", "suppressed")}))
    if summary["expired_suppressions"]:
        print("expired suppressions ignored: "
              + ", ".join(summary["expired_suppressions"]), file=sys.stderr)
    return 2 if findings else 0


def command_validate(args):
    rules = rules_lib.load_rules(args.rules)
    files, manifest = sigma_export.export(rules)
    del files
    print(json.dumps({"rules": len(rules),
                      "sigma_complete": sum(1 for m in manifest
                                            if m["sigma_complete"]),
                      "partial": [m["rule_id"] for m in manifest
                                  if not m["sigma_complete"]],
                      "status": {status: sum(1 for r in rules
                                             if r["status"] == status)
                                 for status in rules_lib.STATUSES}}, indent=2))
    return 0


def command_test(args):
    rules = rules_lib.load_rules(args.rules)
    results = rules_lib.self_test(rules)
    failures = [r for r in results if not r["passed"]]
    coverage = {rule["id"]: {
        "true_positive": len(rule["tests"]["true_positive"]),
        "true_negative": len(rule["tests"]["true_negative"])} for rule in rules}
    print(json.dumps({"rules": len(rules), "cases": len(results),
                      "failed": len(failures), "fixtures": coverage,
                      "failures": failures[:20]}, indent=2))
    return 2 if failures else 0


def command_export(args):
    rules = rules_lib.load_rules(args.rules)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    written = []
    if args.format in ("sigma", "all"):
        files, manifest = sigma_export.export(rules)
        target = output / "sigma"
        target.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (target / name).write_text(content, encoding="utf-8")
            written.append(str(target / name))
        (target / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if args.format in ("kql", "all"):
        target = output / "kql"
        target.mkdir(parents=True, exist_ok=True)
        for rule in rules:
            if rule["type"] in ("match", "threshold"):
                path = target / f"{rule['id'].lower()}.kql"
                path.write_text(sigma_export.to_kql(rule, args.table),
                                encoding="utf-8")
                written.append(str(path))
    if args.format in ("spl", "all"):
        target = output / "spl"
        target.mkdir(parents=True, exist_ok=True)
        for rule in rules:
            if rule["type"] in ("match", "threshold"):
                path = target / f"{rule['id'].lower()}.spl"
                path.write_text(sigma_export.to_spl(rule, args.index),
                                encoding="utf-8")
                written.append(str(path))
    if args.format in ("navigator", "all"):
        path = output / "attack-navigator-layer.json"
        attack_coverage.write_layer(path, rules)
        written.append(str(path))
    print(json.dumps({"format": args.format, "files": len(written)}))
    return 0


def command_coverage(args):
    rules = rules_lib.load_rules(args.rules)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    (output / "attack-coverage.md").write_text(
        attack_coverage.markdown(rules), encoding="utf-8")
    attack_coverage.write_layer(output / "attack-navigator-layer.json", rules)
    print(json.dumps(attack_coverage.summary(rules), indent=2))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="detection_engine.py",
        description="Offline detection-as-code engine with SIEM, chat and "
                    "ticket delivery.")
    parser.add_argument("--version", action="version",
                        version=f"threat-detection-lab {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="evaluate telemetry and report")
    for name in SOURCES:
        run.add_argument(f"--{name.replace('_', '-')}", dest=name,
                         help=f"path to {name} telemetry")
    run.add_argument("--rules", default="rules")
    run.add_argument("--assets", help="asset inventory JSON")
    run.add_argument("--suppressions", help="suppression register JSON")
    run.add_argument("--integrations", help="integration config JSON")
    run.add_argument("--output", required=True)
    run.add_argument("--year", type=int, default=2026,
                     help="year for syslog timestamps, which carry none")
    run.add_argument("--web-host", default="srv-web-01")
    run.add_argument("--min-risk", type=int, default=0)
    run.add_argument("--incident-window", type=int, default=7200)
    run.add_argument("--today", help="override today for suppression expiry")
    run.add_argument("--timeout", type=int, default=15)
    run.add_argument("--send", action="store_true",
                     help="actually deliver to configured integrations")
    run.add_argument("--open-cases", action="store_true",
                     help="create tickets for incidents above the threshold")
    run.add_argument("--overwrite", action="store_true")
    run.set_defaults(handler=command_run)

    validate = subparsers.add_parser("validate", help="validate the rule pack")
    validate.add_argument("--rules", default="rules")
    validate.set_defaults(handler=command_validate)

    test = subparsers.add_parser("test", help="run rule fixtures")
    test.add_argument("--rules", default="rules")
    test.set_defaults(handler=command_test)

    export = subparsers.add_parser("export", help="export rules to platforms")
    export.add_argument("--rules", default="rules")
    export.add_argument("--format", default="all",
                        choices=["sigma", "kql", "spl", "navigator", "all"])
    export.add_argument("--table", default="OcsfEvents",
                        help="normalized table name for KQL output")
    export.add_argument("--index", default="security",
                        help="index for SPL output")
    export.add_argument("--output", required=True)
    export.set_defaults(handler=command_export)

    coverage = subparsers.add_parser("coverage", help="ATT&CK coverage report")
    coverage.add_argument("--rules", default="rules")
    coverage.add_argument("--output", required=True)
    coverage.set_defaults(handler=command_coverage)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (rules_lib.RuleError, normalizers.TelemetryError,
            ocsf.SuppressionError, integrations.IntegrationError,
            OSError, ValueError, KeyError, TypeError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
