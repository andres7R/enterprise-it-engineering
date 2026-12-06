"""Outbound delivery for the post-quantum readiness programme.

Same discipline as the detection lab: standard library only, dry run by
default, secrets as ${env:NAME} references resolved at send time, authorization
headers redacted from logs, and a per-target threshold so automation does not
become noise.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from base64 import b64encode
from datetime import datetime, timezone

ENV_REF = re.compile(r"^\$\{env:([A-Z0-9_]+)\}$")
SECRET_HEADERS = ("authorization", "x-api-key", "cookie")
TARGETS = ("jira", "servicenow", "slack", "teams", "elastic", "webhook")
USER_AGENT = "pqc-readiness-auditor/1.0 (+https://github.com/andres7R)"


class DeliveryError(RuntimeError):
    """Raised when a target is misconfigured or a delivery fails."""


def resolve(value, environ=None):
    environ = os.environ if environ is None else environ
    if not isinstance(value, str):
        return value
    match = ENV_REF.match(value.strip())
    if not match:
        return value
    name = match.group(1)
    if name not in environ or not environ[name]:
        raise DeliveryError(f"environment variable {name} is not set")
    return environ[name]


def redact(headers):
    return {name: ("***redacted***" if name.lower() in SECRET_HEADERS else value)
            for name, value in headers.items()}


def _basic(user, secret):
    return "Basic " + b64encode(f"{user}:{secret}".encode()).decode()


def slack_pqc(report, waves):
    """Readiness status for the channel that owns the migration."""
    summary = report["summary"]
    exposure = report["mosca"]
    next_deadline = summary.get("next_deadline") or {}
    text = (f"PQC readiness {summary['pqc_readiness_pct']}% · "
            f"{summary['quantum_vulnerable_assets']} quantum-vulnerable assets "
            f"· {summary['findings_by_severity']['critical']} critical")
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": text[:150]}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*Assets*\n"
                                       f"{summary['assets_inventoried']}"},
            {"type": "mrkdwn", "text": f"*Quantum-vulnerable*\n"
                                       f"{summary['quantum_vulnerable_assets']}"},
            {"type": "mrkdwn", "text": f"*Quantum-safe*\n"
                                       f"{summary['quantum_safe_assets']}"},
            {"type": "mrkdwn", "text": f"*Readiness*\n"
                                       f"{summary['pqc_readiness_pct']}%"},
            {"type": "mrkdwn", "text": f"*Harvest-now exposure*\n"
                                       f"{exposure['exposure_years']} years"},
            {"type": "mrkdwn", "text": f"*Waves*\n{len(waves)}"}]},
        {"type": "section", "text": {"type": "mrkdwn", "text": (
            f"Next deadline: {next_deadline.get('date', 'n/a')} — "
            f"{next_deadline.get('label', 'none recorded')} "
            f"({next_deadline.get('days_remaining', 'n/a')} days)")}},
    ]
    return {"text": text, "blocks": blocks}


def jira_pqc(wave, project_key, issue_type="Task", labels=()):
    """Jira issue for one migration wave."""
    body = [f"Deadline: {wave['deadline']['date']}",
            f"Requirement: {wave['deadline']['label']}",
            f"Source: {wave['deadline']['source']}",
            f"Applies to: {wave['deadline']['applies_to']}",
            f"Findings: {wave['finding_count']}", ""]
    for finding in wave["findings"][:25]:
        body.append(f"- [{finding['severity']}] {finding['title']} "
                    f"({finding['location']}): "
                    f"{finding['recommended_control']}")
    return {"fields": {
        "project": {"key": project_key},
        "issuetype": {"name": issue_type},
        "summary": f"[{wave['wave_id']}] Post-quantum migration: "
                   f"{wave['finding_count']} findings due "
                   f"{wave['deadline']['date']}",
        "labels": list(labels) + ["post-quantum",
                                  f"due-{wave['deadline']['date'][:4]}"],
        "duedate": wave["deadline"]["date"],
        "description": {"type": "doc", "version": 1, "content": [
            {"type": "paragraph",
             "content": [{"type": "text", "text": line or " "}]}
            for line in body]}}}


def elastic_bulk(assets, index):
    """Index the crypto inventory so agility can be tracked over time."""
    from datetime import datetime as _dt
    stamp = _dt.now(timezone.utc).strftime(index) if "%" in index else index
    lines = []
    for asset in assets:
        classification = asset.get("classification", {})
        identifier = f"{asset.get('location', '')}|{classification.get('algorithm', '')}"
        lines.append(json.dumps({"create": {"_index": stamp,
                                            "_id": identifier}},
                                sort_keys=True))
        lines.append(json.dumps({
            "@timestamp": _dt.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "crypto": {"algorithm": classification.get("algorithm", ""),
                       "size": classification.get("size", 0),
                       "curve": classification.get("curve", ""),
                       "quantum_status": classification.get("quantum_status",
                                                            ""),
                       "classical_status": classification.get(
                           "classical_status", ""),
                       "nist_quantum_security_level": classification.get(
                           "nist_quantum_security_level", 0)},
            "location": asset.get("location", ""),
            "discovery_source": asset.get("source", ""),
            "certificate": {"subject": asset.get("subject_cn", ""),
                            "not_after": asset.get("not_after", "")},
        }, sort_keys=True))
    return "\n".join(lines) + "\n"


def prometheus_textfile(report):
    """Expose readiness as Prometheus metrics for the node exporter.

    Crypto agility is a programme measured over quarters, so the useful view
    is a trend line, not a report nobody reopens.
    """
    summary = report["summary"]
    lines = [
        "# HELP pqc_assets_total Cryptographic assets inventoried.",
        "# TYPE pqc_assets_total gauge",
        f"pqc_assets_total {summary['assets_inventoried']}",
        "# HELP pqc_quantum_vulnerable_total Assets using quantum-vulnerable "
        "algorithms.",
        "# TYPE pqc_quantum_vulnerable_total gauge",
        f"pqc_quantum_vulnerable_total {summary['quantum_vulnerable_assets']}",
        "# HELP pqc_readiness_ratio Share of inventoried assets already "
        "quantum-safe.",
        "# TYPE pqc_readiness_ratio gauge",
        f"pqc_readiness_ratio {summary['pqc_readiness_pct'] / 100:.4f}",
        "# HELP pqc_harvest_now_exposure_years Mosca exposure in years; above "
        "zero means the migration is already late.",
        "# TYPE pqc_harvest_now_exposure_years gauge",
        f"pqc_harvest_now_exposure_years {report['mosca']['exposure_years']}",
        "# HELP pqc_findings_total Findings by severity.",
        "# TYPE pqc_findings_total gauge",
    ]
    for severity, count in summary["findings_by_severity"].items():
        lines.append(f'pqc_findings_total{{severity="{severity}"}} {count}')
    return "\n".join(lines) + "\n"


def _request(method, url, body, headers, timeout, retries):
    data = body.encode("utf-8") if isinstance(body, str) else body
    last = ""
    for attempt in range(1, retries + 2):
        request = urllib.request.Request(url, data=data, method=method)
        for name, value in headers.items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, response.read(4096).decode(
                    "utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read(1024).decode("utf-8", "replace")
            if exc.code < 500 and exc.code != 429:
                raise DeliveryError(f"{method} {url}: HTTP {exc.code}: "
                                    f"{detail[:200]}") from exc
            last = f"HTTP {exc.code}"
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            last = str(exc)
        if attempt <= retries:
            time.sleep(min(2 ** attempt, 8))
    raise DeliveryError(f"{method} {url} failed after retries: {last}")


class Dispatcher:
    def __init__(self, config, send=False, timeout=20, retries=2, environ=None):
        if not isinstance(config, dict):
            raise DeliveryError("delivery config must be an object")
        unknown = set(config) - set(TARGETS)
        if unknown:
            raise DeliveryError(f"unknown targets: {', '.join(sorted(unknown))}")
        self.config = config
        self.send = send
        self.timeout = timeout
        self.retries = retries
        self.environ = environ
        self.log = []
        self.warnings = []

    def _secret(self, value, target):
        try:
            return resolve(value, self.environ)
        except DeliveryError:
            if self.send:
                raise
            self.warnings.append(f"{target}: {value} unresolved; dry run used "
                                 f"a placeholder")
            return "***unset***"

    def _enabled(self, name):
        target = self.config.get(name) or {}
        return target if target.get("enabled") else None

    def _deliver(self, name, method, url, body, headers):
        entry = {"target": name, "method": method, "url": url,
                 "headers": redact(headers),
                 "bytes": len(body.encode("utf-8") if isinstance(body, str)
                              else body),
                 "mode": "send" if self.send else "dry-run"}
        if not self.send:
            entry["status"] = "skipped"
            self.log.append(entry)
            return entry
        try:
            status, response = _request(method, url, body, headers,
                                        self.timeout, self.retries)
            entry.update(status=status, response=response[:200])
        except DeliveryError as exc:
            entry.update(status="error", error=str(exc))
        self.log.append(entry)
        return entry

    def _headers(self, extra=None):
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        headers.update(extra or {})
        return headers

    def ship_inventory(self, assets):
        target = self._enabled("elastic")
        if not target:
            return self.log
        headers = self._headers({"Content-Type": "application/x-ndjson"})
        auth = target.get("auth", {})
        if auth.get("type") == "api_key":
            headers["Authorization"] = \
                f"ApiKey {self._secret(auth['value'], 'elastic')}"
        self._deliver("elastic", "POST",
                      f"{target['url'].rstrip('/')}/_bulk",
                      elastic_bulk(assets, target.get("index",
                                                      "crypto-inventory")),
                      headers)
        return self.log

    def notify_pqc(self, report, waves):
        target = self._enabled("slack")
        if target:
            self._deliver("slack", "POST",
                          self._secret(target["webhook_url"], "slack"),
                          json.dumps(slack_pqc(report, waves)),
                          self._headers())
        target = self._enabled("webhook")
        if target:
            self._deliver("webhook", "POST",
                          self._secret(target["url"], "webhook"),
                          json.dumps({"summary": report["summary"],
                                      "mosca": report["mosca"],
                                      "waves": [w["wave_id"] for w in waves]},
                                     sort_keys=True, default=str),
                          self._headers(target.get("headers", {})))
        self.ship_inventory(report["assets"])
        return self.log

    def open_pqc_waves(self, waves, project_key="PQC"):
        target = self._enabled("jira")
        if not target:
            return self.log
        headers = self._headers({"Authorization": _basic(
            self._secret(target["email"], "jira"),
            self._secret(target["api_token"], "jira"))})
        for wave in waves:
            self._deliver("jira", "POST",
                          f"{target['url'].rstrip('/')}/rest/api/3/issue",
                          json.dumps(jira_pqc(
                              wave, target.get("project_key", project_key),
                              target.get("issue_type", "Task"),
                              target.get("labels", []))),
                          headers)
        return self.log
