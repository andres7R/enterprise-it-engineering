"""Exposure assessment: ingest, enrich, decide, schedule.

The platform answers one question for each vulnerability instance: what should
be done about it, by when, and why. The answer is built from four inputs that
scanners do not combine on their own — the vector recomputed against the
asset's own security requirements, observed exploitation, predicted
exploitation, and what the asset is for.

Everything here is pure: feeds arrive as dictionaries, the clock arrives as a
parameter. Two runs over the same inputs produce the same backlog, which is
what makes a remediation deadline defensible three months later.
"""
from __future__ import annotations

import csv
import json
from datetime import date, datetime, timedelta
from pathlib import Path

import cvss
import ssvc

SCANNER_FIELDS = ["host", "ip", "cve", "title", "component",
                  "installed_version", "fixed_version", "cvss_vector", "port",
                  "first_detected", "last_detected", "scanner", "evidence"]
REQUIREMENT_BY_CRITICALITY = {"critical": "H", "high": "H", "medium": "M",
                              "low": "L"}
OUTCOME_RANK = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
AGING_BUCKETS = ((30, "0-30 days"), (60, "31-60 days"), (90, "61-90 days"),
                 (10 ** 6, "over 90 days"))
MAX_INPUT_BYTES = 64 * 1024 * 1024


class ExposureError(ValueError):
    """Raised when an input document is malformed."""


def _read(path):
    path = Path(path)
    if not path.exists():
        raise ExposureError(f"{path}: file not found")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ExposureError(f"{path}: exceeds the input guard")
    return path


def _json(path, expect=dict):
    path = _read(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ExposureError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, expect):
        raise ExposureError(f"{path}: expected {expect.__name__}")
    return payload


def _iso(value, where):
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError as exc:
        raise ExposureError(f"{where}: invalid ISO-8601 date {value!r}") from exc


def load_assets(path):
    """Asset inventory keyed by hostname. Unknown hosts are not invented."""
    payload = _json(path)
    assets = {}
    for host, record in payload.items():
        if not isinstance(record, dict):
            raise ExposureError(f"asset {host}: object expected")
        criticality = str(record.get("criticality", "medium")).lower()
        exposure = str(record.get("exposure", "internal")).lower()
        if criticality not in REQUIREMENT_BY_CRITICALITY:
            raise ExposureError(f"asset {host}: unknown criticality "
                                f"{criticality!r}")
        if exposure not in ssvc.EXPOSURE_TO_MISSION:
            raise ExposureError(f"asset {host}: unknown exposure {exposure!r}")
        assets[host] = {
            "criticality": criticality, "exposure": exposure,
            "environment": str(record.get("environment", "unknown")),
            "owner": str(record.get("owner", "unassigned")),
            "business_service": str(record.get("business_service", "unknown")),
            "patch_group": str(record.get("patch_group", "ungrouped")),
            "maintenance_window": str(record.get("maintenance_window",
                                                 "unscheduled")),
            "platform": str(record.get("platform", "linux")).lower(),
            "package_manager": str(record.get("package_manager", "apt")).lower(),
            "internet_facing": exposure in ("internet", "dmz"),
        }
    if not assets:
        raise ExposureError("asset inventory is empty")
    return assets


def asset_context(assets, host):
    if host in assets:
        return assets[host]
    return {"criticality": "medium", "exposure": "internal",
            "environment": "unknown", "owner": "unassigned",
            "business_service": "unknown", "patch_group": "ungrouped",
            "maintenance_window": "unscheduled", "platform": "unknown",
            "package_manager": "unknown", "internet_facing": False,
            "unregistered": True}


def load_scanner_csv(path):
    """Load a scanner export. The header is exact; a drifted export fails."""
    path = _read(path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != SCANNER_FIELDS:
            raise ExposureError(
                f"{path}: unexpected header; expected "
                f"{','.join(SCANNER_FIELDS)}")
        rows = []
        for line, row in enumerate(reader, 2):
            if None in row:
                raise ExposureError(f"{path}:{line}: ragged row")
            record = {key: (value or "").strip() for key, value in row.items()}
            for required in ("host", "cve", "title"):
                if not record[required]:
                    raise ExposureError(f"{path}:{line}: {required} is required")
            if not cvss.valid_cve(record["cve"]):
                raise ExposureError(f"{path}:{line}: {record['cve']!r} is not "
                                    f"a CVE identifier")
            record["cve"] = record["cve"].upper()
            record["source"] = "scanner"
            record["line"] = line
            rows.append(record)
    if not rows:
        raise ExposureError(f"{path}: no findings")
    return rows


def load_sbom_findings(path, osv_index=None, osv_detail=None,
                       asset_name=None):
    """Turn a CycloneDX SBOM plus OSV results into vulnerability instances.

    Dependency findings rarely arrive with a CVE, so the OSV advisory
    identifier is carried through and the CVE is taken from its aliases when
    one exists. Dropping advisories that lack a CVE is how teams miss the
    package vulnerabilities that matter most.
    """
    payload = _json(path)
    components = payload.get("components", [])
    if not isinstance(components, list):
        raise ExposureError(f"{path}: components must be an array")
    host = (asset_name
            or str(payload.get("metadata", {}).get("component", {}).get(
                "name", ""))
            or "unknown-application")
    osv_index = (osv_index or {}).get("records", {})
    osv_detail = (osv_detail or {}).get("records", {})
    rows, packages = [], []
    for component in components:
        purl = str(component.get("purl", ""))
        name = str(component.get("name", ""))
        version = str(component.get("version", ""))
        ecosystem = "PyPI" if purl.startswith("pkg:pypi/") else (
            "npm" if purl.startswith("pkg:npm/") else
            "Maven" if purl.startswith("pkg:maven/") else "")
        if not name or not version:
            continue
        packages.append((ecosystem or "PyPI", name, version))
        key = f"{ecosystem or 'PyPI'}:{name}@{version}"
        for advisory in osv_index.get(key, []):
            detail = osv_detail.get(advisory, {})
            aliases = detail.get("aliases", [])
            cve = next((alias for alias in aliases if cvss.valid_cve(alias)),
                       advisory)
            rows.append({
                "host": host, "ip": "", "cve": cve.upper(),
                "title": detail.get("summary", advisory) or advisory,
                "component": f"{name} {version}",
                "installed_version": version,
                "fixed_version": ", ".join(detail.get("fixed_versions", [])),
                "cvss_vector": "", "port": "",
                "first_detected": detail.get("published", "")[:10],
                "last_detected": "", "scanner": "sbom/osv",
                "evidence": purl or key, "advisory": advisory,
                "source": "sbom", "line": 0})
    return rows, packages


def load_exceptions(path, today):
    """Risk acceptance register. Expired entries are reported, not applied."""
    payload = _json(path, list)
    active, expired = [], []
    for index, entry in enumerate(payload):
        if not isinstance(entry, dict):
            raise ExposureError(f"exception {index}: object expected")
        for key in ("id", "cve", "hosts", "reason", "approved_by", "expires",
                    "compensating_control"):
            if key not in entry:
                raise ExposureError(f"exception {index}: {key} is required")
        expires = _iso(entry["expires"], f"exception {entry['id']}")
        record = dict(entry, expires=expires.isoformat())
        (expired if expires < today else active).append(record)
    return active, expired


def _matched_exception(record, exceptions):
    for entry in exceptions:
        if entry["cve"] not in ("*", record["cve"]):
            continue
        hosts = entry["hosts"]
        if hosts == "*" or record["host"] in hosts:
            return entry
    return None


def enrich(rows, assets, kev, epss, nvd, *, today, epss_threshold=0.10,
           exceptions=(), sla_days=None, tree=None):
    """Score, decide and schedule every vulnerability instance."""
    kev_records = (kev or {}).get("records", {})
    epss_records = (epss or {}).get("records", {})
    nvd_records = (nvd or {}).get("records", {})
    epss_model = (epss or {}).get("model_date", "")
    results, seen = [], set()
    for row in rows:
        key = (row["host"], row["cve"], row.get("component", ""))
        if key in seen:
            continue
        seen.add(key)
        asset = asset_context(assets, row["host"])
        vector = row.get("cvss_vector", "")
        if not vector:
            vectors = nvd_records.get(row["cve"], {}).get("vectors", {})
            vector = vectors.get("3.1") or vectors.get("4.0") or \
                vectors.get("3.0") or ""
        kev_entry = kev_records.get(row["cve"])
        epss_entry = epss_records.get(row["cve"], {})
        epss_value = float(epss_entry.get("epss", 0) or 0)
        scored = {"vector": vector, "version": "", "base": None,
                  "temporal": None, "environmental": None, "score": None,
                  "severity": "unknown", "nomenclature": "", "note":
                  "no CVSS vector available from the scanner or NVD"}
        metrics = {}
        if vector:
            requirement = REQUIREMENT_BY_CRITICALITY[asset["criticality"]]
            maturity = ("H" if kev_entry else
                        "P" if epss_value >= epss_threshold else None)
            try:
                contextual = cvss.apply_requirements(
                    vector, confidentiality=requirement, integrity=requirement,
                    availability=requirement, exploit_maturity=maturity)
                scored = cvss.score(contextual, prefer="environmental")
                metrics = cvss.parse(contextual)
            except cvss.CvssError as exc:
                scored = dict(scored, vector=vector, note=str(exc))
        discovered = _iso(row["first_detected"] or today.isoformat(),
                          f"{row['host']}/{row['cve']}")
        decision = ssvc.assess(
            criticality=asset["criticality"], exposure=asset["exposure"],
            kev=bool(kev_entry), epss=epss_value,
            exploit_known=bool(row.get("evidence", "").startswith("exploit:")),
            cvss_metrics=metrics, discovered=discovered,
            sla_days=sla_days, kev_due=(kev_entry or {}).get("due_date") or None,
            tree=tree, epss_threshold=epss_threshold)
        due = _iso(decision["due_date"], f"{row['host']}/{row['cve']} due date")
        age = (today - discovered).days
        exception = _matched_exception(row, exceptions)
        if exception:
            status = "risk accepted"
        elif due < today:
            status = "overdue"
        elif (due - today).days <= 7:
            status = "due soon"
        else:
            status = "open"
        results.append({
            "id": f"{row['host']}|{row['cve']}|{row.get('component', '')}",
            "host": row["host"], "ip": row.get("ip", ""), "cve": row["cve"],
            "title": row["title"], "component": row.get("component", ""),
            "installed_version": row.get("installed_version", ""),
            "fixed_version": row.get("fixed_version", ""),
            "port": row.get("port", ""), "scanner": row.get("scanner", ""),
            "advisory": row.get("advisory", ""),
            "source": row.get("source", "scanner"),
            "first_detected": discovered.isoformat(),
            "last_detected": row.get("last_detected", ""),
            "age_days": age,
            "asset": asset,
            "cvss": {k: scored.get(k) for k in
                     ("vector", "version", "nomenclature", "base", "temporal",
                      "environmental", "severity", "note")},
            "epss": {"score": epss_value,
                     "percentile": float(epss_entry.get("percentile", 0) or 0),
                     "model_date": epss_entry.get("date", epss_model),
                     "scored": bool(epss_entry)},
            "kev": kev_entry,
            "ssvc": decision,
            "due_date": due.isoformat(),
            "status": status,
            "exception": exception,
            "cwe": nvd_records.get(row["cve"], {}).get("cwe", []),
        })
    results.sort(key=lambda r: (
        OUTCOME_RANK[r["ssvc"]["outcome"]],
        0 if r["kev"] else 1,
        -r["epss"]["score"],
        -(r["cvss"]["environmental"] or r["cvss"]["base"] or 0),
        r["cve"], r["host"]))
    for rank, record in enumerate(results, 1):
        record["rank"] = rank
    return results


def metrics(records, today):
    """Programme metrics, including the two that justify the whole approach."""
    actionable = [r for r in records if r["status"] != "risk accepted"]
    overdue = [r for r in actionable if r["status"] == "overdue"]
    by_outcome = {outcome: sum(1 for r in actionable
                               if r["ssvc"]["outcome"] == outcome)
                  for outcome in ssvc.OUTCOMES}
    by_severity = {level: sum(1 for r in actionable
                              if r["cvss"]["severity"] == level)
                   for level in ("critical", "high", "medium", "low", "none",
                                 "unknown")}
    aging = {label: 0 for _, label in AGING_BUCKETS}
    for record in actionable:
        for limit, label in AGING_BUCKETS:
            if record["age_days"] <= limit:
                aging[label] += 1
                break
    # The headline comparison: where severity and priority disagree. These two
    # numbers are the argument for threat-informed prioritization, and they are
    # reported whichever way they fall.
    severe_but_deferred = [r["id"] for r in actionable
                           if (r["cvss"]["base"] or 0) >= 9.0
                           and r["ssvc"]["outcome"] in ("Track", "Track*")]
    moderate_but_urgent = [r["id"] for r in actionable
                           if (r["cvss"]["base"] or 10) < 7.0
                           and r["ssvc"]["outcome"] == "Act"]
    closed = [r for r in records if r.get("remediated_on")]
    resolution_days = [
        (date.fromisoformat(r["remediated_on"]) -
         date.fromisoformat(r["first_detected"])).days for r in closed]
    components = {}
    for record in actionable:
        if record["component"]:
            components[record["component"]] = \
                components.get(record["component"], 0) + 1
    return {
        "generated": today.isoformat(),
        "instances": len(records),
        "actionable": len(actionable),
        "risk_accepted": len(records) - len(actionable),
        "unique_cves": len({r["cve"] for r in records}),
        "assets_affected": len({r["host"] for r in records}),
        "unregistered_assets": sorted({r["host"] for r in records
                                       if r["asset"].get("unregistered")}),
        "by_outcome": by_outcome,
        "by_severity": by_severity,
        "kev_instances": sum(1 for r in actionable if r["kev"]),
        "kev_ransomware": sum(1 for r in actionable if r["kev"] and
                              r["kev"].get("known_ransomware") == "Known"),
        "epss_above_10pct": sum(1 for r in actionable
                                if r["epss"]["score"] >= 0.10),
        "epss_unscored": sum(1 for r in actionable
                             if not r["epss"]["scored"]),
        "no_cvss_vector": sum(1 for r in actionable
                              if r["cvss"]["base"] is None),
        "internet_facing": sum(1 for r in actionable
                               if r["asset"]["internet_facing"]),
        "overdue": len(overdue),
        "overdue_ids": [r["id"] for r in overdue][:50],
        "due_within_7_days": sum(1 for r in actionable
                                 if r["status"] == "due soon"),
        "sla_compliance_pct": (round(100 * (len(actionable) - len(overdue))
                                     / len(actionable), 1)
                               if actionable else 100.0),
        "mean_age_days": (round(sum(r["age_days"] for r in actionable)
                                / len(actionable), 1) if actionable else 0),
        "aging": aging,
        "mean_time_to_remediate_days": (round(sum(resolution_days)
                                              / len(resolution_days), 1)
                                        if resolution_days else None),
        "severe_but_deferred": severe_but_deferred,
        "moderate_but_urgent": moderate_but_urgent,
        "top_components": sorted(components.items(), key=lambda kv: -kv[1])[:10],
    }


def waves(records, *, max_hosts=5, include=("Act", "Attend")):
    """Group work into remediation waves by patch group and change window.

    Remediation is scheduled by the people who own the change window, not by
    the vulnerability scanner's sort order. Waves therefore group by patch
    group first and urgency second, and each wave inherits the earliest due
    date among its members so a slipped wave is visibly late.
    """
    eligible = [r for r in records
                if r["ssvc"]["outcome"] in include
                and r["status"] != "risk accepted"]
    groups = {}
    for record in eligible:
        key = (record["asset"]["patch_group"],
               record["asset"]["maintenance_window"])
        groups.setdefault(key, []).append(record)
    plan = []
    for (patch_group, window) in sorted(groups):
        members = sorted(groups[(patch_group, window)],
                         key=lambda r: (OUTCOME_RANK[r["ssvc"]["outcome"]],
                                        r["due_date"], r["host"]))
        hosts, batches = [], []
        for record in members:
            if record["host"] not in hosts:
                hosts.append(record["host"])
            if len(hosts) > max_hosts:
                batches.append(hosts[:-1])
                hosts = [record["host"]]
        batches.append(hosts)
        for index, batch in enumerate(batches, 1):
            scoped = [r for r in members if r["host"] in batch]
            if not scoped:
                continue
            platforms = sorted({r["asset"]["platform"] for r in scoped})
            plan.append({
                "wave_id": f"WAVE-{patch_group}-{index:02d}".upper(),
                "patch_group": patch_group,
                "maintenance_window": window,
                "hosts": batch,
                "platforms": platforms,
                "package_managers": sorted({r["asset"]["package_manager"]
                                            for r in scoped}),
                "owners": sorted({r["asset"]["owner"] for r in scoped}),
                "instances": len(scoped),
                "cves": sorted({r["cve"] for r in scoped}),
                "kev_cves": sorted({r["cve"] for r in scoped if r["kev"]}),
                "outcomes": sorted({r["ssvc"]["outcome"] for r in scoped},
                                   key=lambda o: OUTCOME_RANK[o]),
                "earliest_due": min(r["due_date"] for r in scoped),
                "peak_epss": round(max(r["epss"]["score"] for r in scoped), 5),
                "peak_cvss": max((r["cvss"]["environmental"] or
                                  r["cvss"]["base"] or 0) for r in scoped),
                "packages": sorted({(r["component"], r["fixed_version"])
                                    for r in scoped if r["component"]}),
                "record_ids": [r["id"] for r in scoped],
            })
    plan.sort(key=lambda wave: (wave["earliest_due"], wave["wave_id"]))
    return plan


def burndown(records, today, horizon=90):
    """Projected open count if every item is closed on its due date."""
    points = []
    open_records = [r for r in records if r["status"] != "risk accepted"]
    for offset in range(0, horizon + 1, 7):
        moment = today + timedelta(days=offset)
        remaining = sum(1 for r in open_records
                        if date.fromisoformat(r["due_date"]) > moment)
        points.append({"date": moment.isoformat(), "remaining": remaining,
                       "overdue": sum(1 for r in open_records
                                      if date.fromisoformat(r["due_date"])
                                      <= moment)})
    return points


def summary(records, feed_log, today):
    computed = metrics(records, today)
    return {
        "generated": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "as_of": today.isoformat(),
        "instances": computed["instances"],
        "actionable": computed["actionable"],
        "act": computed["by_outcome"]["Act"],
        "attend": computed["by_outcome"]["Attend"],
        "kev_instances": computed["kev_instances"],
        "overdue": computed["overdue"],
        "sla_compliance_pct": computed["sla_compliance_pct"],
        "severe_but_deferred": len(computed["severe_but_deferred"]),
        "moderate_but_urgent": len(computed["moderate_but_urgent"]),
        "feeds": feed_log,
    }
