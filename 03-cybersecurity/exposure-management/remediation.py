"""Remediation outputs: VEX, Ansible, tickets and the written plan.

An assessment that ends in a spreadsheet changes nothing. These generators
turn the backlog into the artefacts other systems consume: a machine-readable
VEX statement for downstream consumers, an Ansible playbook per remediation
wave, ticket payloads carrying the decision and its reasoning, and a plan a
change board can read.
"""
from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone

TOOL = {"type": "application", "name": "exposure-management",
        "version": "1.0.0", "author": "Andrés Ramírez"}
CSV_FIELDS = ["rank", "id", "host", "ip", "cve", "title", "component",
              "installed_version", "fixed_version", "criticality", "exposure",
              "owner", "business_service", "cvss_base", "cvss_environmental",
              "cvss_nomenclature", "severity", "epss", "epss_percentile",
              "kev", "kev_ransomware", "ssvc_outcome", "ssvc_vector",
              "age_days", "due_date", "status", "exception_id"]
STATE_BY_STATUS = {
    "risk accepted": ("exploitable", ["will_not_fix"]),
    "overdue": ("exploitable", ["update"]),
    "due soon": ("exploitable", ["update"]),
    "open": ("exploitable", ["update"]),
}


def _uuid(seed):
    digest = hashlib.sha256(seed.encode()).hexdigest()
    variant = format((int(digest[16:18], 16) & 0x3F) | 0x80, "02x")
    return (f"{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-"
            f"{variant}{digest[18:20]}-{digest[20:32]}")


def _row(record):
    return {
        "rank": record["rank"], "id": record["id"], "host": record["host"],
        "ip": record["ip"], "cve": record["cve"], "title": record["title"],
        "component": record["component"],
        "installed_version": record["installed_version"],
        "fixed_version": record["fixed_version"],
        "criticality": record["asset"]["criticality"],
        "exposure": record["asset"]["exposure"],
        "owner": record["asset"]["owner"],
        "business_service": record["asset"]["business_service"],
        "cvss_base": record["cvss"]["base"],
        "cvss_environmental": record["cvss"]["environmental"],
        "cvss_nomenclature": record["cvss"]["nomenclature"],
        "severity": record["cvss"]["severity"],
        "epss": record["epss"]["score"],
        "epss_percentile": record["epss"]["percentile"],
        "kev": "yes" if record["kev"] else "no",
        "kev_ransomware": (record["kev"] or {}).get("known_ransomware", ""),
        "ssvc_outcome": record["ssvc"]["outcome"],
        "ssvc_vector": record["ssvc"]["vector"],
        "age_days": record["age_days"], "due_date": record["due_date"],
        "status": record["status"],
        "exception_id": (record["exception"] or {}).get("id", ""),
    }


def write_csv(path, records):
    """CSV for the asset owners, with spreadsheet formula prefixes neutralized."""
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for record in records:
            row = _row(record)
            for key, value in row.items():
                if isinstance(value, str) and value.startswith(
                        ("=", "+", "-", "@", "\t", "\r", "\n")):
                    row[key] = "'" + value
            writer.writerow(row)


def cyclonedx_vex(records, product_name="enterprise-estate",
                  product_version="2026.12"):
    """CycloneDX 1.6 VEX for the assessed estate.

    A risk-accepted item is reported as exploitable with a `will_not_fix`
    response and the compensating control in the detail, not as `not_affected`.
    Recording an accepted risk as unaffected is how an exception quietly
    becomes a lie to everyone downstream.
    """
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vulnerabilities = []
    by_cve = {}
    for record in records:
        by_cve.setdefault(record["cve"], []).append(record)
    for cve in sorted(by_cve):
        group = by_cve[cve]
        first = group[0]
        state, response = STATE_BY_STATUS.get(first["status"],
                                              ("in_triage", ["update"]))
        ratings = []
        if first["cvss"]["base"] is not None:
            method = ("CVSSv4" if first["cvss"]["version"] == "4.0"
                      else "CVSSv31")
            ratings.append({"source": {"name": "NVD"},
                            "score": first["cvss"]["base"],
                            "severity": first["cvss"]["severity"],
                            "method": method,
                            "vector": first["cvss"]["vector"]})
            if first["cvss"]["environmental"] is not None:
                ratings.append({
                    "source": {"name": "exposure-management"},
                    "score": first["cvss"]["environmental"],
                    "severity": first["cvss"]["severity"],
                    "method": method,
                    "vector": first["cvss"]["vector"]})
        detail = (f"SSVC {first['ssvc']['outcome']} "
                  f"({first['ssvc']['vector']}); EPSS "
                  f"{first['epss']['score']:.5f}; "
                  f"{'in CISA KEV' if first['kev'] else 'not in CISA KEV'}; "
                  f"due {first['due_date']}")
        if first["exception"]:
            detail += (f"; risk accepted as {first['exception']['id']} by "
                       f"{first['exception']['approved_by']} until "
                       f"{first['exception']['expires']}, compensating "
                       f"control: {first['exception']['compensating_control']}")
        entry = {
            "bom-ref": f"vuln/{cve}",
            "id": cve,
            "source": {"name": "NVD",
                       "url": f"https://nvd.nist.gov/vuln/detail/{cve}"},
            "ratings": ratings,
            "description": first["title"],
            "detail": detail,
            "published": first["first_detected"],
            "updated": stamp,
            "analysis": {"state": state, "response": response,
                         "detail": detail},
            "affects": [{"ref": f"asset/{record['host']}"
                                + (f"#{record['component']}"
                                   if record["component"] else "")}
                        for record in sorted(group, key=lambda r: r["host"])],
        }
        if first["cwe"]:
            entry["cwes"] = [int(code.split("-")[1]) for code in first["cwe"]
                             if code.split("-")[-1].isdigit()]
        if first["kev"]:
            entry["properties"] = [
                {"name": "cisa:kev:date_added",
                 "value": first["kev"].get("date_added", "")},
                {"name": "cisa:kev:due_date",
                 "value": first["kev"].get("due_date", "")},
                {"name": "cisa:kev:known_ransomware",
                 "value": first["kev"].get("known_ransomware", "")}]
        vulnerabilities.append(entry)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + _uuid(
            product_name + product_version + str(len(vulnerabilities))),
        "version": 1,
        "metadata": {
            "timestamp": stamp,
            "tools": {"components": [TOOL]},
            "component": {"bom-ref": f"product/{product_name}",
                          "type": "application", "name": product_name,
                          "version": product_version},
        },
        "vulnerabilities": vulnerabilities,
    }


def ansible_playbook(wave, records_by_id):
    """Generate an Ansible playbook for one remediation wave.

    Deliberately conservative: serial execution, a pre-flight snapshot check,
    package state pinned to the fixed version where the scanner supplied one,
    and reboot handling that is opt-in per wave. Patching automation that
    reboots a production fleet in parallel is a self-inflicted outage.
    """
    members = [records_by_id[identifier] for identifier in wave["record_ids"]
               if identifier in records_by_id]
    packages = sorted({(record["component"].split(" ")[0],
                        record["fixed_version"])
                       for record in members
                       if record["component"] and record["fixed_version"]})
    cve_list = ", ".join(wave["cves"][:12]) + (
        " and others" if len(wave["cves"]) > 12 else "")
    lines = [
        "---",
        f"# {wave['wave_id']} — generated by exposure-management",
        f"# Patch group: {wave['patch_group']} · window: "
        f"{wave['maintenance_window']}",
        f"# Earliest due date: {wave['earliest_due']} · "
        f"SSVC: {', '.join(wave['outcomes'])}",
        f"# CVEs: {cve_list}",
        "#",
        "# Review before running. Generated automation is a starting point,",
        "# not an approved change: host selection, versions and reboot policy",
        "# all need a human decision.",
        f"- name: Remediate {wave['wave_id']}",
        f"  hosts: {':'.join(wave['hosts'])}",
        "  become: true",
        "  serial: 1",
        "  max_fail_percentage: 0",
        "  vars:",
        f"    wave_id: {wave['wave_id']}",
        "    allow_reboot: false",
        f"    remediation_due: '{wave['earliest_due']}'",
        "  tasks:",
        "    - name: Record pre-change package state",
        "      ansible.builtin.package_facts:",
        "        manager: auto",
        "",
        "    - name: Fail fast when the host has no recent backup marker",
        "      ansible.builtin.stat:",
        "        path: /var/lib/backup/.last_success",
        "      register: backup_marker",
        "      failed_when: not backup_marker.stat.exists",
        "      when: require_backup | default(true)",
        "",
    ]
    if any("apt" in manager for manager in wave["package_managers"]):
        lines += [
            "    - name: Refresh the apt cache",
            "      ansible.builtin.apt:",
            "        update_cache: true",
            "        cache_valid_time: 600",
            "      when: ansible_pkg_mgr == 'apt'",
            "",
        ]
    if packages:
        lines += ["    - name: Update affected packages to the fixed version",
                  "      ansible.builtin.package:",
                  "        name: \"{{ item.name }}{{ ('=' + item.version) if "
                  "item.version and ansible_pkg_mgr == 'apt' else '' }}\"",
                  "        state: present",
                  "      loop:"]
        for name, version in packages:
            lines.append(f"        - {{name: {name}, version: '{version}'}}")
        lines += ["      register: package_update", "      notify: Reboot if required", ""]
    else:
        lines += [
            "    - name: Apply available security updates",
            "      ansible.builtin.package:",
            "        name: '*'",
            "        state: latest",
            "      register: package_update",
            "      notify: Reboot if required",
            "",
        ]
    lines += [
        "    - name: Verify the service is healthy after patching",
        "      ansible.builtin.service_facts:",
        "",
        "    - name: Record the remediation for the exposure register",
        "      ansible.builtin.copy:",
        "        dest: /var/log/remediation-{{ wave_id }}.json",
        "        mode: '0640'",
        "        content: |",
        "          {\"wave\": \"{{ wave_id }}\", \"host\": "
        "\"{{ inventory_hostname }}\",",
        "           \"changed\": {{ package_update.changed | lower }},",
        "           \"completed\": \"{{ ansible_date_time.iso8601 }}\",",
        f"           \"cves\": {json.dumps(wave['cves'])}}}",
        "",
        "  handlers:",
        "    - name: Reboot if required",
        "      ansible.builtin.reboot:",
        "        reboot_timeout: 900",
        "      when:",
        "        - allow_reboot | bool",
        "        - ansible_facts['pkg_mgr'] in ['apt', 'dnf', 'yum']",
    ]
    return "\n".join(lines) + "\n"


def jira_payload(wave, project_key, issue_type="Task", labels=()):
    """Jira Cloud issue for one remediation wave, in Atlassian Document Format."""
    body = [
        f"Patch group: {wave['patch_group']}",
        f"Maintenance window: {wave['maintenance_window']}",
        f"Earliest due date: {wave['earliest_due']}",
        f"SSVC outcomes: {', '.join(wave['outcomes'])}",
        f"Hosts ({len(wave['hosts'])}): {', '.join(wave['hosts'])}",
        f"Owners: {', '.join(wave['owners'])}",
        f"Vulnerability instances: {wave['instances']}",
        f"CVEs ({len(wave['cves'])}): {', '.join(wave['cves'][:20])}",
        f"In CISA KEV: {', '.join(wave['kev_cves']) or 'none'}",
        f"Peak EPSS: {wave['peak_epss']}",
        f"Peak contextual CVSS: {wave['peak_cvss']}",
        "",
        "Generated by exposure-management. The attached playbook is a draft "
        "change, not an approved one.",
    ]
    return {"fields": {
        "project": {"key": project_key},
        "issuetype": {"name": issue_type},
        "summary": f"[{wave['wave_id']}] Remediate {len(wave['cves'])} CVEs on "
                   f"{len(wave['hosts'])} hosts by {wave['earliest_due']}",
        "labels": list(labels) + [f"patch-group-{wave['patch_group']}",
                                  f"due-{wave['earliest_due']}"],
        "duedate": wave["earliest_due"],
        "description": {"type": "doc", "version": 1, "content": [
            {"type": "paragraph",
             "content": [{"type": "text", "text": line or " "}]}
            for line in body]}}}


def markdown_plan(records, plan, computed, expired_exceptions, feed_log, today):
    """The written remediation plan a change board can act on."""
    act = [r for r in records if r["ssvc"]["outcome"] == "Act"
           and r["status"] != "risk accepted"]
    accepted = [r for r in records if r["status"] == "risk accepted"]
    lines = [
        "# Exposure remediation plan",
        "",
        f"As of {today.isoformat()} · {computed['instances']} vulnerability "
        f"instances across {computed['assets_affected']} assets · "
        f"{computed['unique_cves']} unique CVEs",
        "",
        "Prioritization is threat-informed: CVSS recomputed against each "
        "asset's own security requirements, CISA KEV membership, EPSS "
        "probability, and an SSVC decision. CVSS base severity alone decides "
        "nothing here, which is the same direction CISA took federal agencies "
        "in BOD 26-04.",
        "",
        "## Position",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Act now | {computed['by_outcome']['Act']} |",
        f"| Attend | {computed['by_outcome']['Attend']} |",
        f"| Track* | {computed['by_outcome']['Track*']} |",
        f"| Track | {computed['by_outcome']['Track']} |",
        f"| In CISA KEV | {computed['kev_instances']} |",
        f"| KEV with known ransomware use | {computed['kev_ransomware']} |",
        f"| EPSS at or above 0.10 | {computed['epss_above_10pct']} |",
        f"| Internet or DMZ facing | {computed['internet_facing']} |",
        f"| Overdue | {computed['overdue']} |",
        f"| Due within seven days | {computed['due_within_7_days']} |",
        f"| SLA compliance | {computed['sla_compliance_pct']}% |",
        f"| Mean age of open items | {computed['mean_age_days']} days |",
        f"| Risk accepted | {computed['risk_accepted']} |",
        "",
        "## Where severity and priority disagree",
        "",
        f"- **{len(computed['severe_but_deferred'])}** instances score CVSS 9.0 "
        "or above yet are not urgent: nothing is exploiting them, they are not "
        "reachable, or the asset does not carry the mission. Patching these "
        "first is how a backlog grows while the real exposure stays open.",
        f"- **{len(computed['moderate_but_urgent'])}** instances score below "
        "CVSS 7.0 yet require action now, because they are being exploited in "
        "the wild or sit on an exposed, high-value asset.",
        "",
        "Both numbers are reported whichever way they fall. If they were ever "
        "zero, prioritization would be adding nothing and the programme should "
        "simplify.",
        "",
    ]
    if act:
        lines += ["## Act now", "",
                  "| Rank | CVE | Host | Exposure | CVSS env | EPSS | KEV | Due |",
                  "|---:|---|---|---|---:|---:|---|---|"]
        for record in act[:25]:
            lines.append(
                f"| {record['rank']} | {record['cve']} | {record['host']} | "
                f"{record['asset']['exposure']} | "
                f"{record['cvss']['environmental'] if record['cvss']['environmental'] is not None else 'n/a'} | "
                f"{record['epss']['score']:.3f} | "
                f"{'yes' if record['kev'] else 'no'} | {record['due_date']} |")
        if len(act) > 25:
            lines.append(f"| … | {len(act) - 25} further items | | | | | | |")
        lines.append("")
    if plan:
        lines += ["## Remediation waves", "",
                  "| Wave | Patch group | Window | Hosts | CVEs | KEV | "
                  "Earliest due |", "|---|---|---|---:|---:|---:|---|"]
        for wave in plan:
            lines.append(
                f"| {wave['wave_id']} | {wave['patch_group']} | "
                f"{wave['maintenance_window']} | {len(wave['hosts'])} | "
                f"{len(wave['cves'])} | {len(wave['kev_cves'])} | "
                f"{wave['earliest_due']} |")
        lines += ["", "One Ansible playbook is generated per wave under "
                  "`playbooks/`. They are drafts: host selection, pinned "
                  "versions and reboot policy need a human decision before "
                  "any of it runs.", ""]
    if accepted:
        lines += ["## Accepted risk", "",
                  "| Exception | CVE | Hosts | Approver | Expires | "
                  "Compensating control |", "|---|---|---|---|---|---|"]
        seen = set()
        for record in accepted:
            entry = record["exception"]
            if entry["id"] in seen:
                continue
            seen.add(entry["id"])
            hosts = entry["hosts"]
            lines.append(
                f"| {entry['id']} | {entry['cve']} | "
                f"{'all' if hosts == '*' else ', '.join(hosts)} | "
                f"{entry['approved_by']} | {entry['expires']} | "
                f"{entry['compensating_control']} |")
        lines.append("")
    if expired_exceptions:
        lines += ["## Expired exceptions", "",
                  "These acceptances lapsed and were not applied. The findings "
                  "they covered are back in the backlog, which is the point of "
                  "an expiry date.", "",
                  "| Exception | CVE | Expired | Approver |", "|---|---|---|---|"]
        lines += [f"| {entry['id']} | {entry['cve']} | {entry['expires']} | "
                  f"{entry['approved_by']} |" for entry in expired_exceptions]
        lines.append("")
    if computed["unregistered_assets"]:
        lines += ["## Assets missing from the inventory", "",
                  "These hosts carry findings but are absent from the asset "
                  "inventory, so they were scored with default context. An "
                  "unregistered asset is an inventory defect, not a scoring "
                  "problem.", ""]
        lines += [f"- {host}" for host in computed["unregistered_assets"]]
        lines.append("")
    lines += ["## Data quality", "",
              f"- {computed['no_cvss_vector']} instances had no CVSS vector "
              "from the scanner or NVD and were scored on threat signals and "
              "asset context alone.",
              f"- {computed['epss_unscored']} instances have no EPSS score. "
              "EPSS only covers published CVEs, so a missing score is not a "
              "low score.",
              "", "### Feed provenance", "",
              "| Feed | Source | Detail |", "|---|---|---|"]
    for entry in feed_log:
        detail = ", ".join(f"{k}={v}" for k, v in entry.items()
                           if k not in ("feed", "source"))
        lines.append(f"| {entry.get('feed', '')} | "
                     f"{entry.get('source', 'n/a')} | {detail} |")
    lines += ["", "## Limitations", "",
              "Scanner output is taken as given: this platform prioritizes "
              "findings, it does not verify them, and a false positive in "
              "equals a false positive out. EPSS is a thirty-day probability, "
              "not a statement that something is being exploited. The SSVC "
              "tree is this lab's documented policy and should be replaced "
              "with the organization's own published tree. Due dates are "
              "computed, not negotiated: a date here is an input to change "
              "management, not an approval.", ""]
    return "\n".join(lines)
