"""Written and tabular reports for capacity, licensing and consolidation.

The JSON output is for machines. A consolidation proposal has to survive a
change board, a finance review and a hardware owner who is being asked to give
up a host, so it needs prose that states the assumptions and a table the
owners can read.
"""
from __future__ import annotations

import csv

HOST_FIELDS = ["host", "sockets", "cores_per_socket", "physical_cores",
               "licensed_cores", "minimum_padding", "allocated_vcpu",
               "vcpu_per_core", "decision"]


def write_hosts_csv(path, analysis, plan=None):
    """Per-host licensing and ratio table, safe to open in a spreadsheet."""
    licence = (analysis.get("licensing") or {}).get("position", {})
    ratio = (analysis.get("licensing") or {}).get("ratio", {})
    allocated = {entry["host"]: entry for entry in ratio.get("per_host", [])}
    retired = set((plan or {}).get("retired", []))
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=HOST_FIELDS)
        writer.writeheader()
        for entry in licence.get("per_host", []):
            host = entry["host"]
            row = {
                "host": host,
                "sockets": entry["sockets"],
                "cores_per_socket": entry["cores_per_socket"],
                "physical_cores": entry["physical_cores"],
                "licensed_cores": entry["licensed_cores"],
                "minimum_padding": entry["minimum_padding"],
                "allocated_vcpu": allocated.get(host, {}).get("allocated_vcpu",
                                                              ""),
                "vcpu_per_core": allocated.get(host, {}).get("vcpu_per_core",
                                                             ""),
                "decision": "retire" if host in retired else "retain",
            }
            for key, value in row.items():
                if isinstance(value, str) and value.startswith(
                        ("=", "+", "-", "@", "\t", "\r", "\n")):
                    row[key] = "'" + value
            writer.writerow(row)


def _money(value, currency, term):
    return f"{value:,.0f} {currency} per {term}"


def markdown(analysis, plan=None):
    """The report a change board can act on."""
    policy = analysis["policy"]
    licence = analysis.get("licensing")
    lines = [
        "# Cluster capacity, licensing and consolidation",
        "",
        f"Policy: reserve {policy['reserve_pct']}%, CPU ratio "
        f"{policy['cpu_ratio']}:1, growth {policy['growth_pct']}%. "
        f"Redundancy evaluated: {analysis.get('redundancy', 'N+1')}.",
        "",
        "## Capacity position",
        "",
        "| Dimension | Effective capacity | Projected demand | Headroom |",
        "|---|---:|---:|---:|",
    ]
    for key, label in (("vcpu", "vCPU (after ratio)"),
                       ("ram_mib", "RAM (MiB)"),
                       ("storage_gib", "Storage (GiB)")):
        total = analysis["capacity"][key]
        used = analysis["demand"][key]
        lines.append(f"| {label} | {total:,} | {used:,} | {total - used:,} |")
    verdict = ("feasible" if analysis["n_plus_one"] else "**not feasible**")
    lines += [
        "",
        f"Baseline and single-host failure: {verdict} under this model.",
        "",
    ]
    failures = [s for s in analysis["failure_scenarios"] if not s["feasible"]]
    if failures:
        lines += ["### Hosts whose loss the cluster does not absorb", "",
                  "| Host lost | Overloaded | VMs that cannot be placed |",
                  "|---|---|---|"]
        for scenario in failures:
            lines.append(f"| {', '.join(scenario['removed'])} | "
                         f"{', '.join(scenario['overloaded']) or 'none'} | "
                         f"{', '.join(scenario['unplaced']) or 'none'} |")
        lines.append("")

    if licence:
        position = licence["position"]
        ratio = licence["ratio"]
        lines += [
            "## Licensing position",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| Hosts | {position['hosts']} |",
            f"| Physical cores | {position['physical_cores']:,} |",
            f"| Licensed cores | {position['licensed_cores']:,} |",
            f"| Billable cores | {position['billable_cores']:,} |",
            f"| Cores billed only by the per-CPU minimum | "
            f"{position['minimum_padding_cores']:,} |",
            f"| Cost | {_money(position['cost_per_term'], position['currency'], position['term'])} |",
            f"| Allocated vCPU | {ratio['allocated_vcpu']:,} |",
            f"| Achieved ratio | {ratio['vcpu_per_core']} vCPU per core |",
            f"| Target ratio | "
            f"{ratio['target_vcpu_per_core'] or 'not set'} |",
            "",
        ]
        if position["minimum_padding_cores"]:
            lines += [
                f"**{position['minimum_padding_cores']} cores are paid for and "
                f"cannot run a workload.** They exist because each socket is "
                f"billed at the contractual minimum of "
                f"{licence['policy']['min_cores_per_cpu']} cores regardless of "
                f"how many it actually has. Hosts below that minimum are the "
                f"cheapest in the fleet to retire and the most expensive to "
                f"keep.",
                "",
            ]
        if ratio["releasable_cores_at_target"] is not None:
            releasable = ratio["releasable_cores_at_target"]
            lines += [
                f"At the {ratio['target_vcpu_per_core']}:1 target ratio, "
                + (f"**{releasable} physical cores** could be released before "
                   f"the target is reached."
                   if releasable > 0 else
                   f"the cluster is already at or past the target by "
                   f"{abs(releasable)} cores, so consolidation would breach "
                   f"it."),
                "",
            ]

    if plan and plan["steps"]:
        lines += [
            "## Consolidation plan",
            "",
            f"Objective: {plan['objective']}. {plan['method']}",
            "",
            "| Step | Retire | Cores released | Cumulative cores | Ratio after | Within target |",
            "|---:|---|---:|---:|---:|---|",
        ]
        for step in plan["steps"]:
            within = step["ratio_after"]["within_target"]
            lines.append(
                f"| {step['step']} | {step['retire']} | "
                f"{step['cores_released_this_step']} | "
                f"{step['cumulative']['cores_released']} | "
                f"{step['ratio_after']['vcpu_per_core']} | "
                f"{'yes' if within else 'no' if within is False else 'n/a'} |")
        lines += [
            "",
            f"**Result.** Retire {len(plan['retired'])} of "
            f"{plan['licence_before']['hosts']} hosts "
            f"({', '.join(plan['retired'])}), releasing "
            f"{plan['cores_released']:,} billable cores: "
            f"{_money(plan['cost_avoided_per_term'], plan['currency'], plan['term'])} "
            f"avoided. {plan['redundancy']} redundancy is preserved and the "
            f"final ratio is {plan['final_ratio']['vcpu_per_core']} vCPU per "
            f"core.",
            "",
            f"Remaining cores billed only by the per-CPU minimum: "
            f"{plan['licence_after']['minimum_padding_cores']}.",
            "",
        ]
        binding = plan.get("binding_constraint") or {}
        if binding.get("explanation"):
            lines += [f"**What stops it going further.** "
                      f"{binding['explanation']}", ""]
            if binding.get("per_dimension"):
                lines += ["| Dimension | Worst remaining headroom | On host | "
                          "When losing |", "|---|---:|---|---|"]
                for dimension, entry in binding["per_dimension"].items():
                    lines.append(f"| {dimension} | "
                                 f"{entry['slack'] * 100:.1f}% | "
                                 f"{entry['host']} | {entry['on_loss_of']} |")
                lines.append("")
        if plan["steps"][-1]["moves"]:
            lines += ["### Virtual machines that move", "",
                      "| VM | From | To |", "|---|---|---|"]
            lines += [f"| {move['vm']} | {move['from']} | {move['to']} |"
                      for move in plan["steps"][-1]["moves"][:40]]
            if len(plan["steps"][-1]["moves"]) > 40:
                lines.append(f"| … | {len(plan['steps'][-1]['moves']) - 40} "
                             f"further moves | |")
            lines.append("")
        blocked = [entry for entry in plan["rejections"]
                   if entry["host"] in plan["retained"]]
        if blocked:
            lines += ["### Why the remaining hosts stay", "",
                      "| Host | Reason |", "|---|---|"]
            seen = set()
            for entry in blocked:
                if entry["host"] in seen:
                    continue
                seen.add(entry["host"])
                lines.append(f"| {entry['host']} | {entry['reason']} |")
            lines.append("")
    elif plan:
        lines += ["## Consolidation plan", "",
                  "No host can be retired while holding "
                  f"{plan['redundancy']} redundancy"
                  + (" and the ratio target"
                     if plan["policy"]["target_vcpu_per_core"] else "")
                  + ". The rejections below say why.", "",
                  "| Host | Reason |", "|---|---|"]
        seen = set()
        for entry in plan["rejections"]:
            if entry["host"] in seen:
                continue
            seen.add(entry["host"])
            lines.append(f"| {entry['host']} | {entry['reason']} |")
        lines.append("")

    lines += ["## Assumptions and limitations", ""]
    if licence:
        lines += [f"- {caveat}" for caveat in licence["caveats"]]
    lines += [f"- {item}" for item in analysis["limitations"]]
    if plan:
        lines += [f"- {item}" for item in plan["limitations"]]
    lines += [
        "",
        "This is a planning document produced from a static inventory. It is "
        "an input to a change process and never an authorization to power off "
        "a host.",
        "",
    ]
    return "\n".join(lines)
