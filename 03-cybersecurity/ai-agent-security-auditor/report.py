"""Reporting: Markdown, CSV and SARIF 2.1.0.

SARIF is the integration that matters. A findings file nobody opens changes
nothing; the same findings uploaded as SARIF appear on the pull request that
introduced the configuration, which is where an MCP server is actually added.
"""
from __future__ import annotations

import csv
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from checks import (AGENTIC_CATEGORIES, MCP_CATEGORIES, SEVERITY_ORDER)

TOOL_NAME = "ai-agent-security-auditor"
TOOL_VERSION = "1.0.0"
INFORMATION_URI = "https://github.com/andres7R/enterprise-it-engineering"
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
               "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.3", "high": "7.7", "medium": "5.2",
                     "low": "3.1", "info": "1.0"}
CSV_FIELDS = ["severity", "check_id", "owasp_mcp", "owasp_agentic", "server",
              "location", "title", "evidence", "remediation"]


def write_csv(path, findings):
    with Path(path).open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for finding in findings:
            row = {key: finding.get(key, "") for key in CSV_FIELDS}
            for key, value in row.items():
                if isinstance(value, str) and value.startswith(
                        ("=", "+", "-", "@", "\t", "\r", "\n")):
                    row[key] = "'" + value
            writer.writerow(row)


def sarif(findings, base_dir=None):
    """Build a SARIF 2.1.0 log for code scanning ingestion."""
    rules, rule_index = [], {}
    for finding in findings:
        if finding["check_id"] in rule_index:
            continue
        rule_index[finding["check_id"]] = len(rules)
        rules.append({
            "id": finding["check_id"],
            "name": finding["check_id"].replace("-", ""),
            "shortDescription": {"text": finding["title"][:200]},
            "fullDescription": {"text": finding["detail"][:900]},
            "help": {"text": finding["remediation"],
                     "markdown": f"**{finding['owasp_mcp']} "
                                 f"{finding['owasp_mcp_name']}**\n\n"
                                 f"{finding['remediation']}"},
            "defaultConfiguration": {
                "level": SARIF_LEVEL[finding["severity"]]},
            "properties": {
                "tags": ["security", "mcp", finding["owasp_mcp"],
                         finding["owasp_agentic"]],
                "security-severity": SECURITY_SEVERITY[finding["severity"]],
                "owaspMcp": finding["owasp_mcp"],
                "owaspAgentic": finding["owasp_agentic"],
            },
        })
    results = []
    for finding in findings:
        location = finding["location"] or "unknown"
        if base_dir:
            try:
                location = str(Path(location).resolve().relative_to(
                    Path(base_dir).resolve()))
            except (ValueError, OSError):
                location = str(location)
        results.append({
            "ruleId": finding["check_id"],
            "ruleIndex": rule_index[finding["check_id"]],
            "level": SARIF_LEVEL[finding["severity"]],
            "message": {"text": f"{finding['title']}. {finding['detail']}"[:1000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": location.replace("\\", "/")},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{"name": finding["server"] or "config",
                                      "kind": "resource"}],
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(
                    f"{finding['check_id']}|{finding['server']}|{location}"
                    .encode()).hexdigest()[:32]},
            "properties": {"evidence": finding["evidence"],
                           "owaspMcp": finding["owasp_mcp"],
                           "owaspAgentic": finding["owasp_agentic"],
                           "severity": finding["severity"]},
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME, "version": TOOL_VERSION,
                "informationUri": INFORMATION_URI,
                "semanticVersion": TOOL_VERSION,
                "rules": rules}},
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")}],
            "results": results,
            "columnKind": "utf16CodeUnits",
        }],
    }


def markdown(findings, servers, configs, tools, score, policy, errors):
    by_severity = {level: sum(1 for f in findings if f["severity"] == level)
                   for level in SEVERITY_ORDER}
    by_mcp = {}
    for finding in findings:
        by_mcp.setdefault(finding["owasp_mcp"], []).append(finding)
    remote = [server for server in servers if server["is_remote"]]
    lines = [
        "# AI agent and MCP security assessment",
        "",
        f"{len(servers)} MCP servers across {len(configs)} configuration "
        f"files · {len(tools)} tool definitions reviewed · posture "
        f"{score['score']}/100 ({score['grade']})",
        "",
        "Checked against the **OWASP MCP Top 10** and the **OWASP Top 10 for "
        "Agentic Applications (2026)**. The MCP specification defines no "
        "normative security requirements, so the configuration file is the "
        "control surface: what a server is given is what the agent can be "
        "persuaded to do with it.",
        "",
        "## Position",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| MCP servers | {len(servers)} |",
        f"| Remote servers | {len(remote)} |",
        f"| Tool definitions | {len(tools)} |",
        f"| Critical findings | {by_severity['critical']} |",
        f"| High findings | {by_severity['high']} |",
        f"| Medium findings | {by_severity['medium']} |",
        f"| Low and informational | "
        f"{by_severity['low'] + by_severity['info']} |",
        f"| Posture score | {score['score']}/100 |",
        "",
        f"Score method: {score['method']}.",
        "",
        "## Coverage by OWASP MCP category",
        "",
        "| Category | Name | Findings |",
        "|---|---|---:|",
    ]
    for code, name in MCP_CATEGORIES.items():
        lines.append(f"| {code} | {name} | {len(by_mcp.get(code, []))} |")
    lines += ["", "A category with no findings means no check in this run "
              "produced one, not that the risk is absent. MCP03 tool "
              "poisoning in particular can only be assessed when a tool "
              "manifest is supplied with `--manifest`.", ""]
    lines += ["## Findings", ""]
    if not findings:
        lines += ["No findings. Check that the expected configuration files "
                  "were actually discovered before concluding anything from "
                  "this.", ""]
    for finding in findings:
        lines += [
            f"### {finding['severity'].upper()} · {finding['title']}",
            "",
            f"- Check: `{finding['check_id']}`",
            f"- OWASP MCP: {finding['owasp_mcp']} "
            f"{finding['owasp_mcp_name']}",
            f"- OWASP Agentic: {finding['owasp_agentic']} "
            f"{finding['owasp_agentic_name']}",
            f"- Server: `{finding['server'] or 'n/a'}`",
            f"- Location: `{finding['location'] or 'n/a'}`",
            f"- Evidence: `{finding['evidence'] or 'n/a'}`",
            "",
            finding["detail"],
            "",
            f"**Remediation.** {finding['remediation']}",
            "",
        ]
    lines += ["## Servers reviewed", "",
              "| Server | Transport | Source | Configuration |",
              "|---|---|---|---|"]
    for server in servers:
        source = server["package"] or server["url"] or server["command"] \
            or "unknown"
        lines.append(f"| `{server['name']}` | {server['transport']} | "
                     f"`{source}` | `{server['config_path']}` |")
    lines.append("")
    if policy.get("approved_servers") is None:
        lines += ["No approved inventory was supplied, so shadow servers "
                  "could not be identified. Supply one with `--policy`.", ""]
    if errors:
        lines += ["## Discovery errors", "",
                  "| Location | Error |", "|---|---|"]
        lines += [f"| `{entry.get('path', '')}` | {entry.get('error', '')} |"
                  for entry in errors]
        lines.append("")
    lines += [
        "## Limitations",
        "",
        "This audits configuration and manifests, not running agents. It does "
        "not execute or contact a server, so a server that behaves "
        "differently at runtime than its manifest claims will pass. Secret "
        "detection reports credential-shaped values and never reproduces "
        "them; a high-entropy identifier that is not a secret will appear and "
        "should be suppressed by context rather than by lowering the "
        "threshold. Tool poisoning detection is pattern-based: it catches the "
        "published techniques, not an adversary who writes carefully. The "
        "OWASP lists move, and this catalogue maps no check to ASI09 rather "
        "than inventing an approximate mapping. Verify both lists against the "
        "current OWASP publications before using this for a compliance "
        "claim.",
        "",
    ]
    return "\n".join(lines)
