"""AI Agent Security Auditor — MCP configuration and tool manifest review.

    discover -> normalize -> check -> score -> report (Markdown, CSV, SARIF)

Reads configuration only: no MCP server is executed or contacted. Designed to
run in CI on the pull request that adds a server, which is the moment the
decision is actually made.

Usage:
    python ai_agent_audit.py audit --path examples/configs \\
        --manifest examples/manifests/filesystem-tools.json \\
        --manifest examples/manifests/poisoned-tools.json \\
        --policy examples/policy.json --output reports

    python ai_agent_audit.py audit --path . --fail-on high --sarif-only
    python ai_agent_audit.py catalogue

Exit codes: 0 clean, 1 input error, 2 findings at or above --fail-on.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import checks
import mcpscan
import report

VERSION = "1.0.0"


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


def command_audit(args):
    policy = _load_json(args.policy, {}) or {}
    if not isinstance(policy, dict):
        raise ValueError("policy must be a JSON object")
    servers, configs, errors = mcpscan.load_all(
        args.path or ["."], recurse=not args.no_recurse,
        exclude=tuple(args.exclude or ()))
    tools = []
    for manifest in args.manifest or []:
        tools += mcpscan.load_manifest(manifest)
    if not servers and not tools and not args.allow_empty:
        # Finding nothing is a mistake in a targeted audit and a clean result
        # in a repository-wide sweep. The default is strict; --allow-empty is
        # how the sweep says which case it is.
        raise ValueError("no MCP configuration or manifest was found; check "
                         "--path, or pass --allow-empty if an absence is the "
                         "expected result. Discovery looks for "
                         + ", ".join(mcpscan.WELL_KNOWN))

    findings = checks.run_all(servers, configs, tools, policy)
    score = checks.posture(findings, servers)
    sarif_log = report.sarif(findings, args.base_dir)

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    artifacts = {"findings.sarif": json.dumps(sarif_log, indent=2) + "\n"}
    if not args.sarif_only:
        artifacts.update({
            "ai-agent-security.md": report.markdown(
                findings, servers, configs, tools, score, policy, errors),
            "findings.json": json.dumps(
                {"version": VERSION, "posture": score, "servers": servers,
                 "tools": tools, "findings": findings,
                 "discovery_errors": errors}, indent=2,
                ensure_ascii=False, default=str) + "\n",
            "inventory.json": json.dumps(
                [{"name": s["name"], "transport": s["transport"],
                  "source": s["package"] or s["url"] or s["command"],
                  "config_path": s["config_path"]} for s in servers],
                indent=2) + "\n",
        })
    for name, content in artifacts.items():
        target = output / name
        if target.exists() and not args.overwrite:
            raise ValueError(f"{target}: report already exists; pass "
                             f"--overwrite")
        target.write_text(content, encoding="utf-8")
    if not args.sarif_only:
        csv_path = output / "findings.csv"
        if csv_path.exists():
            if not args.overwrite:
                raise ValueError(f"{csv_path}: report already exists")
            csv_path.unlink()
        report.write_csv(csv_path, findings)

    by_severity = {level: sum(1 for f in findings if f["severity"] == level)
                   for level in checks.SEVERITY_ORDER}
    print(json.dumps({"servers": len(servers), "tools": len(tools),
                      "findings": len(findings), "posture": score["score"],
                      "grade": score["grade"], **by_severity}))
    if errors:
        print(f"discovery errors: {len(errors)}", file=sys.stderr)
    threshold = checks.SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings
                if checks.SEVERITY_ORDER[f["severity"]] <= threshold]
    return 2 if blocking else 0


def command_catalogue(args):
    print(json.dumps({
        "version": VERSION,
        "owasp_mcp_top_10": checks.MCP_CATEGORIES,
        "owasp_agentic_top_10": checks.AGENTIC_CATEGORIES,
        "unmapped_agentic_categories": ["ASI09"],
        "severity_weights": checks.SEVERITY_WEIGHT,
        "discovery_filenames": list(mcpscan.WELL_KNOWN),
        "nested_paths": list(mcpscan.NESTED_PATHS),
    }, indent=2))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ai_agent_audit.py",
        description="Audit MCP server configurations and tool manifests "
                    "against the OWASP MCP and Agentic Top 10.")
    parser.add_argument("--version", action="version",
                        version=f"{report.TOOL_NAME} {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit", help="audit configurations")
    audit.add_argument("--path", action="append",
                       help="configuration file or directory, repeatable")
    audit.add_argument("--manifest", action="append",
                       help="tool manifest JSON, repeatable")
    audit.add_argument("--policy",
                       help="approved inventory, allowed scopes and limits")
    audit.add_argument("--output", required=True)
    audit.add_argument("--base-dir",
                       help="make SARIF locations relative to this directory")
    audit.add_argument("--fail-on", default="high",
                       choices=list(checks.SEVERITY_ORDER))
    audit.add_argument("--sarif-only", action="store_true",
                       help="write only the SARIF log, for CI upload")
    audit.add_argument("--allow-empty", action="store_true",
                       help="treat 'no MCP configuration found' as a clean "
                            "result instead of an error, for repository-wide "
                            "sweeps")
    audit.add_argument("--exclude", action="append",
                       help="fnmatch pattern of paths to skip, repeatable; "
                            "use it to keep deliberately insecure fixtures "
                            "out of a repository-wide run")
    audit.add_argument("--no-recurse", action="store_true")
    audit.add_argument("--overwrite", action="store_true")
    audit.set_defaults(handler=command_audit)

    catalogue = subparsers.add_parser("catalogue",
                                      help="print the check catalogue")
    catalogue.set_defaults(handler=command_catalogue)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (mcpscan.McpScanError, OSError, ValueError, KeyError,
            TypeError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
