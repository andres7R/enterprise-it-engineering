"""Exposure Management — risk-based vulnerability prioritization and scheduling.

    ingest -> enrich (CVSS-BE, EPSS, KEV, NVD) -> SSVC decide -> schedule
           -> plan, VEX, playbooks, tickets

Usage:
    python exposure_management.py feeds --cache cache --status
    python exposure_management.py feeds --cache cache --refresh \\
        --scanner examples/scanner-export.csv
    python exposure_management.py assess --scanner examples/scanner-export.csv \\
        --sbom examples/sbom.cdx.json --assets examples/assets.json \\
        --exceptions examples/exceptions.json --cache examples/feed-cache \\
        --output reports --today 2026-12-05
    python exposure_management.py score --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \\
        --criticality critical --exposure internet --kev

Exit codes: 0 clean, 1 input or delivery error, 2 items require action now,
3 items are overdue.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

import cvss
import delivery
import exposure
import feeds as feeds_module
import remediation
import ssvc

VERSION = "1.0.0"


def _today(value):
    if not value:
        return date.today()
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"--today must be ISO-8601: {value}") from exc


def _load_config(path):
    if not path:
        return {}
    target = Path(path)
    if not target.exists():
        raise ValueError(f"{target}: file not found")
    return json.loads(target.read_text(encoding="utf-8"))


def command_feeds(args):
    client = feeds_module.Feeds(args.cache, refresh=args.refresh,
                               timeout=args.timeout,
                               nvd_api_key=args.nvd_api_key)
    if args.status:
        print(json.dumps({"cache": str(Path(args.cache)),
                          "feeds": client.status()}, indent=2))
        return 0
    cves = []
    if args.scanner:
        cves = [row["cve"] for row in exposure.load_scanner_csv(args.scanner)]
    requested = args.feed or ["kev", "epss", "nvd"]
    collected = {}
    if "kev" in requested:
        collected["kev"] = client.kev()["count"]
    if "epss" in requested:
        if not cves:
            raise ValueError("EPSS needs --scanner so it knows which CVEs to "
                             "request")
        collected["epss"] = client.epss(cves)["count"]
    if "nvd" in requested:
        if not cves:
            raise ValueError("NVD needs --scanner so it knows which CVEs to "
                             "request")
        collected["nvd"] = client.nvd(cves)["count"]
    print(json.dumps({"refreshed": args.refresh, "records": collected,
                      "log": client.log}, indent=2))
    return 0


def command_assess(args):
    today = _today(args.today)
    assets = exposure.load_assets(args.assets)
    client = feeds_module.Feeds(args.cache, refresh=False, timeout=args.timeout)
    rows, packages = [], []
    if args.scanner:
        rows += exposure.load_scanner_csv(args.scanner)
    if args.sbom:
        osv_index = osv_detail = None
        try:
            osv_index = client.osv([])
        except feeds_module.FeedError:
            osv_index = None
        try:
            osv_detail = client.osv_detail([])
        except feeds_module.FeedError:
            osv_detail = None
        sbom_rows, sbom_packages = exposure.load_sbom_findings(
            args.sbom, osv_index, osv_detail, args.sbom_asset)
        rows += sbom_rows
        packages += sbom_packages
    if not rows:
        raise ValueError("no findings were loaded; supply --scanner or --sbom")

    cves = [row["cve"] for row in rows]
    kev = epss = nvd = None
    degraded = []
    for name, loader in (("kev", lambda: client.kev()),
                         ("epss", lambda: client.epss(cves)),
                         ("nvd", lambda: client.nvd(cves))):
        try:
            value = loader()
        except feeds_module.FeedError as exc:
            degraded.append({"feed": name, "error": str(exc)})
            value = None
        if name == "kev":
            kev = value
        elif name == "epss":
            epss = value
        else:
            nvd = value
    if degraded and args.require_feeds:
        raise ValueError("required feeds unavailable: "
                         + "; ".join(entry["feed"] for entry in degraded))

    active_exceptions, expired = ([], [])
    if args.exceptions:
        active_exceptions, expired = exposure.load_exceptions(args.exceptions,
                                                              today)
    tree = _load_config(args.tree) or None
    sla = _load_config(args.sla) or None
    if sla and set(sla) != set(ssvc.DEFAULT_SLA_DAYS):
        raise ValueError("the SLA file must define every SSVC outcome: "
                         + ", ".join(ssvc.DEFAULT_SLA_DAYS))

    records = exposure.enrich(
        rows, assets, kev, epss, nvd, today=today,
        epss_threshold=args.epss_threshold, exceptions=active_exceptions,
        sla_days=sla, tree=tree)
    computed = exposure.metrics(records, today)
    plan = exposure.waves(records, max_hosts=args.max_hosts)
    projection = exposure.burndown(records, today)
    vex = remediation.cyclonedx_vex(records, args.product_name,
                                    args.product_version)
    feed_log = client.log + degraded
    by_id = {record["id"]: record for record in records}
    payloads = [remediation.jira_payload(wave, args.jira_project,
                                         labels=["exposure-management"])
                for wave in plan]

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    artifacts = {
        "findings.json": json.dumps(records, indent=2, ensure_ascii=False) + "\n",
        "metrics.json": json.dumps(computed, indent=2) + "\n",
        "waves.json": json.dumps(plan, indent=2) + "\n",
        "burndown.json": json.dumps(projection, indent=2) + "\n",
        "vex.cdx.json": json.dumps(vex, indent=2) + "\n",
        "remediation-plan.md": remediation.markdown_plan(
            records, plan, computed, expired, feed_log, today),
        "run-summary.json": json.dumps(
            exposure.summary(records, feed_log, today), indent=2) + "\n",
        "jira-payloads.json": json.dumps(payloads, indent=2) + "\n",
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
    remediation.write_csv(csv_path, records)
    playbooks = output / "playbooks"
    playbooks.mkdir(exist_ok=True)
    for wave in plan:
        (playbooks / f"{wave['wave_id'].lower()}.yml").write_text(
            remediation.ansible_playbook(wave, by_id), encoding="utf-8")

    if args.integrations:
        dispatcher = delivery.Dispatcher(_load_config(args.integrations),
                                         send=args.send, timeout=args.timeout)
        dispatcher.ship_findings(records)
        dispatcher.notify(computed, plan, today.isoformat())
        if args.open_cases:
            dispatcher.open_waves(payloads)
        (output / "delivery-log.json").write_text(json.dumps(
            {"mode": "send" if args.send else "dry-run",
             "warnings": dispatcher.warnings,
             "deliveries": dispatcher.log}, indent=2) + "\n", encoding="utf-8")
        errors = [entry for entry in dispatcher.log
                  if entry.get("status") == "error"]
        if errors and args.send:
            print(json.dumps({"delivery_errors": errors}, indent=2),
                  file=sys.stderr)
            return 1

    print(json.dumps({
        "instances": computed["instances"],
        "act": computed["by_outcome"]["Act"],
        "attend": computed["by_outcome"]["Attend"],
        "overdue": computed["overdue"],
        "kev": computed["kev_instances"],
        "sla_compliance_pct": computed["sla_compliance_pct"],
        "waves": len(plan),
        "severe_but_deferred": len(computed["severe_but_deferred"]),
        "moderate_but_urgent": len(computed["moderate_but_urgent"])}))
    if degraded:
        print("degraded feeds: " + ", ".join(entry["feed"]
                                             for entry in degraded),
              file=sys.stderr)
    if expired:
        print("expired exceptions ignored: "
              + ", ".join(entry["id"] for entry in expired), file=sys.stderr)
    if computed["overdue"]:
        return 3
    return 2 if computed["by_outcome"]["Act"] else 0


def command_score(args):
    """Score one vulnerability interactively: the calculator, with context."""
    requirement = exposure.REQUIREMENT_BY_CRITICALITY[args.criticality]
    maturity = "H" if args.kev else ("P" if args.epss >= args.epss_threshold
                                     else None)
    vector = cvss.apply_requirements(args.vector, requirement, requirement,
                                     requirement, maturity)
    scored = cvss.score(vector, prefer="environmental")
    metrics = cvss.parse(vector)
    decision = ssvc.assess(criticality=args.criticality,
                           exposure=args.exposure, kev=args.kev,
                           epss=args.epss, cvss_metrics=metrics,
                           discovered=_today(args.today),
                           epss_threshold=args.epss_threshold)
    print(json.dumps({"cvss": scored, "contextual_vector": vector,
                      "ssvc": decision}, indent=2))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="exposure_management.py",
        description="Risk-based exposure management: CVSS with environmental "
                    "context, EPSS, CISA KEV and SSVC decisions.")
    parser.add_argument("--version", action="version",
                        version=f"exposure-management {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    feeds_parser = subparsers.add_parser("feeds", help="refresh or inspect feeds")
    feeds_parser.add_argument("--cache", required=True)
    feeds_parser.add_argument("--refresh", action="store_true",
                              help="fetch from the network; without it the "
                                   "cache is authoritative")
    feeds_parser.add_argument("--status", action="store_true")
    feeds_parser.add_argument("--scanner", help="scanner export, to know which "
                                                "CVEs to request")
    feeds_parser.add_argument("--feed", action="append",
                              choices=["kev", "epss", "nvd"])
    feeds_parser.add_argument("--nvd-api-key")
    feeds_parser.add_argument("--timeout", type=int, default=30)
    feeds_parser.set_defaults(handler=command_feeds)

    assess = subparsers.add_parser("assess", help="assess and schedule")
    assess.add_argument("--scanner")
    assess.add_argument("--sbom", help="CycloneDX SBOM for dependency findings")
    assess.add_argument("--sbom-asset",
                        help="inventory key for the SBOM's component; defaults "
                             "to the SBOM metadata component name")
    assess.add_argument("--assets", required=True)
    assess.add_argument("--exceptions")
    assess.add_argument("--cache", required=True)
    assess.add_argument("--output", required=True)
    assess.add_argument("--today")
    assess.add_argument("--epss-threshold", type=float, default=0.10)
    assess.add_argument("--max-hosts", type=int, default=5)
    assess.add_argument("--sla", help="JSON overriding days per SSVC outcome")
    assess.add_argument("--tree", help="JSON SSVC decision tree to use instead "
                                       "of the lab policy")
    assess.add_argument("--product-name", default="enterprise-estate")
    assess.add_argument("--product-version", default="2026.12")
    assess.add_argument("--jira-project", default="VULN")
    assess.add_argument("--integrations")
    assess.add_argument("--send", action="store_true")
    assess.add_argument("--open-cases", action="store_true")
    assess.add_argument("--require-feeds", action="store_true",
                        help="fail instead of degrading when a feed is absent")
    assess.add_argument("--timeout", type=int, default=30)
    assess.add_argument("--overwrite", action="store_true")
    assess.set_defaults(handler=command_assess)

    score = subparsers.add_parser("score", help="score one vulnerability")
    score.add_argument("--vector", required=True)
    score.add_argument("--criticality", default="medium",
                       choices=sorted(exposure.REQUIREMENT_BY_CRITICALITY))
    score.add_argument("--exposure", default="internal",
                       choices=sorted(ssvc.EXPOSURE_TO_MISSION))
    score.add_argument("--epss", type=float, default=0.0)
    score.add_argument("--epss-threshold", type=float, default=0.10)
    score.add_argument("--kev", action="store_true")
    score.add_argument("--today")
    score.set_defaults(handler=command_score)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (exposure.ExposureError, cvss.CvssError, ssvc.SsvcError,
            feeds_module.FeedError, delivery.DeliveryError, OSError,
            ValueError, KeyError, TypeError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
