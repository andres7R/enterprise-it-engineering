"""PQC Readiness Auditor — cryptographic inventory, CBOM and migration plan.

    discover -> classify -> expose (Mosca) -> CBOM -> plan -> deliver

Usage:
    python pqc_audit.py audit --certs 'examples/certs/*.pem' \\
        --ssh-config examples/ssh/sshd_config \\
        --ssh-config examples/ssh/ssh_config \\
        --source examples/source --policy examples/policy.json \\
        --output reports --today 2026-12-05

    python pqc_audit.py scan-tls --targets examples/tls-targets.txt \\
        --authorized --output reports

    python pqc_audit.py classify --algorithm RSA --size 2048
    python pqc_audit.py deadlines

Exit codes: 0 clean, 1 input error, 2 quantum-vulnerable assets found,
3 critical findings that are exploitable today.
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import sys
from datetime import date
from pathlib import Path

import cryptoscan
import delivery
import pqc

VERSION = "1.0.0"
CSV_FIELDS = ["severity", "id", "title", "location", "source", "deadline",
              "detail", "recommended_control"]


def _today(value):
    if not value:
        return date.today()
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"--today must be ISO-8601: {value}") from exc


def _expand(patterns):
    paths = []
    for pattern in patterns or []:
        matches = sorted(glob.glob(pattern))
        if not matches:
            raise ValueError(f"{pattern}: no files matched")
        paths += matches
    return paths


def _load_json(path, default=None):
    if not path:
        return default
    target = Path(path)
    if not target.exists():
        raise ValueError(f"{target}: file not found")
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{target}: invalid JSON: {exc}") from exc


def _write(output, artifacts, overwrite):
    output.mkdir(parents=True, exist_ok=True)
    for name, content in artifacts.items():
        target = output / name
        if target.exists() and not overwrite:
            raise ValueError(f"{target}: report already exists; pass "
                             f"--overwrite")
        target.write_text(content, encoding="utf-8")


def _write_csv(path, findings, overwrite):
    if path.exists():
        if not overwrite:
            raise ValueError(f"{path}: report already exists")
        path.unlink()
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for finding in findings:
            row = {key: finding.get(key, "") for key in CSV_FIELDS}
            for key, value in row.items():
                if isinstance(value, str) and value.startswith(
                        ("=", "+", "-", "@", "\t", "\r", "\n")):
                    row[key] = "'" + value
            writer.writerow(row)


def command_audit(args):
    today = _today(args.today)
    policy = _load_json(args.policy, {}) or {}
    certificates, errors = cryptoscan.scan_cert_files(_expand(args.certs))
    tls_assets = _load_json(args.tls_results, {"endpoints": []}) or {}
    tls_endpoints = tls_assets.get("endpoints", [])
    ssh_directives, ssh_errors = cryptoscan.scan_ssh_config(
        _expand(args.ssh_config))
    errors += ssh_errors
    source_hits, source_stats = ([], {"files_scanned": 0, "skipped": []})
    if args.source:
        source_hits, source_stats = cryptoscan.scan_source(args.source)
    if not (certificates or tls_endpoints or ssh_directives or source_hits):
        raise ValueError("nothing was discovered; supply --certs, "
                         "--ssh-config, --source or --tls-results")

    report = pqc.assess(certificates, tls_endpoints, ssh_directives,
                        source_hits, policy=policy, today=today)
    report["discovery_errors"] = errors
    report["source_stats"] = source_stats
    waves = pqc.migration_plan(report)
    cbom_document = pqc.cbom(report, args.product_name, args.product_version)

    output = Path(args.output)
    _write(output, {
        "pqc-readiness.md": pqc.markdown(report, waves, cbom_document),
        "inventory.json": json.dumps(report, indent=2, ensure_ascii=False)
        + "\n",
        "cbom.cdx.json": json.dumps(cbom_document, indent=2) + "\n",
        "migration-waves.json": json.dumps(waves, indent=2) + "\n",
        "metrics.prom": delivery.prometheus_textfile(report),
        "run-summary.json": json.dumps({
            "as_of": report["as_of"], "version": VERSION,
            **report["summary"], "discovery_errors": len(errors)},
            indent=2, default=str) + "\n",
    }, args.overwrite)
    _write_csv(output / "findings.csv", report["findings"], args.overwrite)

    if args.integrations:
        dispatcher = delivery.Dispatcher(_load_json(args.integrations, {}),
                                         send=args.send)
        dispatcher.notify_pqc(report, waves)
        if args.open_cases:
            dispatcher.open_pqc_waves(waves, args.jira_project)
        (output / "delivery-log.json").write_text(json.dumps(
            {"mode": "send" if args.send else "dry-run",
             "warnings": dispatcher.warnings,
             "deliveries": dispatcher.log}, indent=2) + "\n",
            encoding="utf-8")
        if args.send and any(e.get("status") == "error"
                             for e in dispatcher.log):
            return 1

    summary = report["summary"]
    print(json.dumps({
        "assets": summary["assets_inventoried"],
        "quantum_vulnerable": summary["quantum_vulnerable_assets"],
        "quantum_safe": summary["quantum_safe_assets"],
        "readiness_pct": summary["pqc_readiness_pct"],
        "critical": summary["findings_by_severity"]["critical"],
        "high": summary["findings_by_severity"]["high"],
        "already_late": summary["already_late"],
        "waves": len(waves)}))
    if errors:
        print(f"discovery errors: {len(errors)}", file=sys.stderr)
    if summary["findings_by_severity"]["critical"]:
        return 3
    return 2 if summary["quantum_vulnerable_assets"] else 0


def command_scan_tls(args):
    targets = Path(args.targets).read_text(encoding="utf-8").splitlines() \
        if args.targets else args.target or []
    if not targets:
        raise ValueError("supply --targets or at least one --target")
    endpoints, errors = cryptoscan.scan_tls(targets, timeout=args.timeout,
                                            authorized=args.authorized)
    payload = {"generated": date.today().isoformat(), "endpoints": endpoints,
               "errors": errors}
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    target = output / "tls-endpoints.json"
    if target.exists() and not args.overwrite:
        raise ValueError(f"{target}: already exists; pass --overwrite")
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"endpoints": len(endpoints), "errors": len(errors)}))
    return 0 if endpoints else 1


def command_classify(args):
    classification = pqc.classify_algorithm(args.algorithm, args.size,
                                            args.curve)
    print(json.dumps(classification, indent=2))
    return 0


def command_deadlines(args):
    today = _today(args.today)
    rows = [dict(entry, days_remaining=(date.fromisoformat(entry["date"])
                                        - today).days)
            for entry in pqc.DEADLINES]
    print(json.dumps({"as_of": today.isoformat(), "deadlines": rows}, indent=2))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pqc_audit.py",
        description="Post-quantum readiness: cryptographic inventory, CBOM "
                    "and a migration plan anchored to published deadlines.")
    parser.add_argument("--version", action="version",
                        version=f"pqc-readiness-auditor {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit", help="discover, classify and plan")
    audit.add_argument("--certs", action="append",
                       help="glob of certificate files, repeatable")
    audit.add_argument("--ssh-config", action="append",
                       help="sshd_config or ssh_config path, repeatable")
    audit.add_argument("--source", help="source tree to scan for primitives")
    audit.add_argument("--tls-results",
                       help="output of scan-tls, to include live endpoints")
    audit.add_argument("--policy",
                       help="JSON with data_lifetime_years, migration_years "
                            "and threat_year")
    audit.add_argument("--output", required=True)
    audit.add_argument("--today")
    audit.add_argument("--product-name", default="enterprise-estate")
    audit.add_argument("--product-version", default="2026.12")
    audit.add_argument("--integrations")
    audit.add_argument("--jira-project", default="PQC")
    audit.add_argument("--send", action="store_true")
    audit.add_argument("--open-cases", action="store_true")
    audit.add_argument("--overwrite", action="store_true")
    audit.set_defaults(handler=command_audit)

    tls = subparsers.add_parser("scan-tls", help="probe TLS endpoints")
    tls.add_argument("--targets", help="file of host:port lines")
    tls.add_argument("--target", action="append")
    tls.add_argument("--authorized", action="store_true",
                     help="required: confirms authorization to connect to "
                          "the named endpoints")
    tls.add_argument("--timeout", type=float, default=6.0)
    tls.add_argument("--output", required=True)
    tls.add_argument("--overwrite", action="store_true")
    tls.set_defaults(handler=command_scan_tls)

    classify = subparsers.add_parser("classify", help="classify one algorithm")
    classify.add_argument("--algorithm", required=True)
    classify.add_argument("--size", type=int, default=0)
    classify.add_argument("--curve", default="")
    classify.set_defaults(handler=command_classify)

    deadlines = subparsers.add_parser("deadlines",
                                      help="published migration deadlines")
    deadlines.add_argument("--today")
    deadlines.set_defaults(handler=command_deadlines)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (cryptoscan.ScanError, pqc.PqcError, delivery.DeliveryError,
            OSError, ValueError, KeyError, TypeError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
