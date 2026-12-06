"""Outbound integrations for findings and incidents.

Detections are worthless if they stay in a report, so this module ships them
where the work happens: the SIEM or data lake, the chat channel the duty
analyst watches, and the ticket queue that carries accountability.

Design rules, all of them deliberate:

* Standard library only. urllib.request is enough for REST and keeps the
  project dependency-free, which is what makes it safe to run from a cron job
  on a jump host.
* Dry run is the default. Nothing leaves the process unless --send is passed;
  a dry run prints the exact request it would have made, with secrets redacted.
* Secrets never live in the repository. Config values use ${env:NAME} and are
  resolved at send time; a missing variable is a hard error, not a silent skip.
* Severity routing per target. The lake gets everything, chat gets high and
  above, the ticket queue gets critical. That is the difference between
  automation and an alert storm.
* Payload builders are pure functions, so every integration is unit tested
  offline without a single socket being opened.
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

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2,
                 "high": 3, "critical": 4}
ENV_REF = re.compile(r"^\$\{env:([A-Z0-9_]+)\}$")
SECRET_HEADERS = ("authorization", "x-api-key", "cookie")
TARGETS = ("elastic", "opensearch", "splunk_hec", "sentinel", "slack",
           "teams", "jira", "servicenow", "webhook")
USER_AGENT = "threat-detection-lab/1.0 (+https://github.com/andres7R)"


class IntegrationError(RuntimeError):
    """Raised when a target is misconfigured or a delivery fails."""


def resolve(value, environ=None):
    """Resolve ${env:NAME} references. Literals pass through unchanged."""
    environ = os.environ if environ is None else environ
    if not isinstance(value, str):
        return value
    match = ENV_REF.match(value.strip())
    if not match:
        return value
    name = match.group(1)
    if name not in environ or not environ[name]:
        raise IntegrationError(f"environment variable {name} is not set")
    return environ[name]


def redact(headers):
    return {name: ("***redacted***" if name.lower() in SECRET_HEADERS else value)
            for name, value in headers.items()}


def _basic(user, secret):
    token = b64encode(f"{user}:{secret}".encode()).decode()
    return f"Basic {token}"


def eligible(records, minimum):
    rank = SEVERITY_RANK[str(minimum).lower()]
    return [r for r in records
            if SEVERITY_RANK.get(str(r.get("severity", "low")).lower(), 0) >= rank]


def _summary(record):
    unmapped = record.get("unmapped", {})
    return {
        "rule_id": unmapped.get("rule_id", ""),
        "title": record.get("finding_info", {}).get("title", ""),
        "severity": record.get("severity", ""),
        "risk": record.get("risk_score", 0),
        "host": record.get("device", {}).get("hostname", ""),
        "user": record.get("actor", {}).get("user", {}).get("name", ""),
        "src_ip": record.get("src_endpoint", {}).get("ip", ""),
        "count": record.get("count", 1),
        "first_seen": unmapped.get("first_seen", ""),
        "last_seen": unmapped.get("last_seen", ""),
        "runbook": unmapped.get("runbook", ""),
        "triage": unmapped.get("triage", ""),
        "techniques": [a["technique"]["uid"] for a in record.get("attacks", [])],
    }


# --- payload builders -------------------------------------------------------

def elastic_bulk(records, index):
    """Elasticsearch/OpenSearch _bulk body: action line plus document line."""
    stamp = datetime.now(timezone.utc).strftime(index) if "%" in index else index
    lines = []
    for record in records:
        lines.append(json.dumps({"create": {
            "_index": stamp,
            "_id": record["metadata"]["uid"]}}, sort_keys=True))
        lines.append(json.dumps(record, sort_keys=True))
    return "\n".join(lines) + "\n"


def splunk_hec(records, index, sourcetype, host):
    """Splunk HTTP Event Collector batch: concatenated event envelopes."""
    chunks = []
    for record in records:
        chunks.append(json.dumps({
            "time": record["time"] / 1000, "host": host,
            "source": "threat-detection-lab", "sourcetype": sourcetype,
            "index": index, "event": record}, sort_keys=True))
    return "".join(chunks)


def sentinel_rows(records):
    """Microsoft Sentinel Logs Ingestion rows for a custom DCR stream."""
    rows = []
    for record in records:
        summary = _summary(record)
        rows.append({
            "TimeGenerated": record["unmapped"]["last_seen"],
            "RuleId": summary["rule_id"], "Title": summary["title"],
            "Severity": summary["severity"], "RiskScore": summary["risk"],
            "Host": summary["host"], "AccountName": summary["user"],
            "SourceIp": summary["src_ip"], "EventCount": summary["count"],
            "Techniques": ",".join(summary["techniques"]),
            "FindingUid": record["metadata"]["uid"],
            "Finding": json.dumps(record, sort_keys=True)})
    return rows


def slack_message(incidents, findings, run_uid):
    """Slack Block Kit payload: the incident view, not a wall of findings."""
    top = incidents[:5]
    blocks = [{"type": "header", "text": {
        "type": "plain_text",
        "text": f"Detection run {run_uid[:8]}: {len(findings)} findings, "
                f"{len(incidents)} incidents"}}]
    for incident in top:
        chain = " → ".join(t["name"] for t in incident["kill_chain"])
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": (
            f"*{incident['incident_id']}* · risk *{incident['risk_score']}*"
            f" · {incident['severity']}\n"
            f"entity `{incident['entity']}` · hosts "
            f"{', '.join(incident['hosts']) or 'n/a'}\n"
            f"{chain}\n"
            f"{incident['finding_count']} findings between "
            f"{incident['first_seen']} and {incident['last_seen']}")}})
    if not top:
        blocks.append({"type": "section", "text": {
            "type": "mrkdwn", "text": "No findings above the routing threshold."}})
    return {"text": f"Detection run {run_uid[:8]}: {len(incidents)} incidents",
            "blocks": blocks}


def teams_message(incidents, findings, run_uid):
    """Microsoft Teams Adaptive Card payload for an incoming webhook."""
    body = [{"type": "TextBlock", "size": "Large", "weight": "Bolder",
             "text": f"Detection run {run_uid[:8]}"},
            {"type": "TextBlock", "isSubtle": True, "wrap": True,
             "text": f"{len(findings)} findings, {len(incidents)} incidents"}]
    for incident in incidents[:5]:
        body.append({"type": "FactSet", "facts": [
            {"title": "Incident", "value": incident["incident_id"]},
            {"title": "Risk", "value": str(incident["risk_score"])},
            {"title": "Entity", "value": incident["entity"]},
            {"title": "Kill chain", "value": " > ".join(
                t["name"] for t in incident["kill_chain"])}]})
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"type": "AdaptiveCard", "version": "1.4", "body": body,
                    "$schema": "http://adaptivecards.io/schemas/"
                               "adaptive-card.json"}}]}


def jira_issue(incident, project_key, issue_type, labels):
    """Jira Cloud issue payload with an Atlassian Document Format description."""
    lines = [f"Entity: {incident['entity']}",
             f"Risk score: {incident['risk_score']} "
             f"({incident['severity']})",
             f"Window: {incident['first_seen']} to {incident['last_seen']}",
             f"Hosts: {', '.join(incident['hosts']) or 'n/a'}",
             f"Accounts: {', '.join(incident['users']) or 'n/a'}",
             f"Kill chain: {' > '.join(t['name'] for t in incident['kill_chain'])}",
             f"Techniques: {', '.join(incident['techniques'])}",
             f"Runbooks: {', '.join(incident['runbooks']) or 'n/a'}", "",
             "Timeline:"]
    lines += [f"- {step['ts']} {step['rule_id']} {step['title']} "
              f"(risk {step['risk_score']})" for step in incident["timeline"]]
    return {"fields": {
        "project": {"key": project_key},
        "issuetype": {"name": issue_type},
        "summary": f"[{incident['incident_id']}] {incident['severity']} "
                   f"activity on {incident['entity']}",
        "labels": list(labels) + [f"risk-{incident['risk_score']}"],
        "description": {"type": "doc", "version": 1, "content": [
            {"type": "paragraph",
             "content": [{"type": "text", "text": line or " "}]}
            for line in lines]}}}


def servicenow_record(incident, assignment_group):
    """ServiceNow Security Incident Response record payload."""
    impact = {"critical": "1", "high": "2", "medium": "3",
              "low": "4"}.get(incident["severity"].lower(), "3")
    return {
        "short_description": f"[{incident['incident_id']}] "
                             f"{incident['severity']} activity on "
                             f"{incident['entity']}",
        "description": json.dumps(incident, indent=2, sort_keys=True),
        "category": "Security", "subcategory": "Detection",
        "impact": impact, "urgency": impact,
        "assignment_group": assignment_group,
        "correlation_id": incident["incident_id"],
        "u_risk_score": str(incident["risk_score"]),
    }


# --- transport --------------------------------------------------------------

def _request(method, url, body, headers, timeout, verify_tls, retries):
    data = body.encode("utf-8") if isinstance(body, str) else body
    context = None if verify_tls else ssl._create_unverified_context()  # noqa: SLF001
    last = ""
    for attempt in range(1, retries + 2):
        request = urllib.request.Request(url, data=data, method=method)
        for name, value in headers.items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=timeout,
                                        context=context) as response:
                return response.status, response.read(4096).decode(
                    "utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read(1024).decode("utf-8", "replace")
            if exc.code < 500 and exc.code != 429:
                raise IntegrationError(
                    f"{method} {url} failed with {exc.code}: {detail[:200]}") from exc
            last = f"{exc.code}: {detail[:200]}"
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            last = str(exc)
        if attempt <= retries:
            time.sleep(min(2 ** attempt, 8))
    raise IntegrationError(f"{method} {url} failed after retries: {last}")


class Dispatcher:
    """Resolves configuration, builds requests and either prints or sends them."""

    def __init__(self, config, send=False, timeout=15, retries=2, environ=None):
        if not isinstance(config, dict):
            raise IntegrationError("integration config must be an object")
        unknown = set(config) - set(TARGETS)
        if unknown:
            raise IntegrationError(f"unknown targets: {', '.join(sorted(unknown))}")
        self.config = config
        self.send = send
        self.timeout = timeout
        self.retries = retries
        self.environ = environ
        self.log = []
        self.warnings = []

    def _secret(self, value, target):
        """Resolve a secret, tolerating absence during a dry run.

        CI must be able to render every request without holding production
        credentials, so a dry run substitutes a visible placeholder and records
        a warning. With --send a missing variable is still a hard failure.
        """
        try:
            return resolve(value, self.environ)
        except IntegrationError:
            if self.send:
                raise
            self.warnings.append(
                f"{target}: {value} is unresolved; dry run used a placeholder")
            return "***unset***"

    def _enabled(self, name):
        target = self.config.get(name) or {}
        return target if target.get("enabled") else None

    def _deliver(self, name, method, url, body, headers, verify_tls=True):
        entry = {"target": name, "method": method, "url": url,
                 "headers": redact(headers), "bytes": len(
                     body.encode("utf-8") if isinstance(body, str) else body),
                 "mode": "send" if self.send else "dry-run"}
        if not self.send:
            entry["status"] = "skipped"
            self.log.append(entry)
            return entry
        try:
            status, response = _request(method, url, body, headers, self.timeout,
                                        verify_tls, self.retries)
            entry.update(status=status, response=response[:200])
        except IntegrationError as exc:
            entry.update(status="error", error=str(exc))
        self.log.append(entry)
        return entry

    def _json_headers(self, extra=None):
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        headers.update(extra or {})
        return headers

    def ship_findings(self, findings):
        for name in ("elastic", "opensearch"):
            target = self._enabled(name)
            if not target:
                continue
            records = eligible(findings, target.get("min_severity", "informational"))
            if not records:
                continue
            auth = target.get("auth", {})
            headers = self._json_headers({"Content-Type": "application/x-ndjson"})
            if auth.get("type") == "api_key":
                headers["Authorization"] = f"ApiKey {self._secret(auth['value'], name)}"
            elif auth.get("type") == "basic":
                headers["Authorization"] = _basic(
                    self._secret(auth["user"], name),
                    self._secret(auth["value"], name))
            self._deliver(name, "POST",
                          f"{target['url'].rstrip('/')}/_bulk",
                          elastic_bulk(records, target.get("index",
                                                           "ocsf-findings")),
                          headers, target.get("verify_tls", True))
        target = self._enabled("splunk_hec")
        if target:
            records = eligible(findings, target.get("min_severity", "informational"))
            if records:
                headers = self._json_headers({
                    "Authorization": f"Splunk {self._secret(target['token'], 'splunk_hec')}"})
                self._deliver("splunk_hec", "POST",
                              f"{target['url'].rstrip('/')}/services/collector/event",
                              splunk_hec(records, target.get("index", "main"),
                                         target.get("sourcetype", "ocsf:detection"),
                                         target.get("host", "detection-lab")),
                              headers, target.get("verify_tls", True))
        target = self._enabled("sentinel")
        if target:
            records = eligible(findings, target.get("min_severity", "informational"))
            if records:
                token = self._sentinel_token(target)
                headers = self._json_headers({"Authorization": f"Bearer {token}"})
                url = (f"{target['dce_url'].rstrip('/')}/dataCollectionRules/"
                       f"{target['dcr_immutable_id']}/streams/"
                       f"{target['stream_name']}?api-version=2023-01-01")
                self._deliver("sentinel", "POST", url,
                              json.dumps(sentinel_rows(records), sort_keys=True),
                              headers)
        return self.log

    def _sentinel_token(self, target):
        """Client-credentials token for the Logs Ingestion API."""
        if not self.send:
            return "dry-run-token"
        form = ("grant_type=client_credentials"
                f"&client_id={resolve(target['client_id'], self.environ)}"
                f"&client_secret={resolve(target['client_secret'], self.environ)}"
                "&scope=https%3A%2F%2Fmonitor.azure.com%2F.default")
        status, payload = _request(
            "POST",
            f"https://login.microsoftonline.com/"
            f"{resolve(target['tenant_id'], self.environ)}/oauth2/v2.0/token",
            form, {"Content-Type": "application/x-www-form-urlencoded",
                   "User-Agent": USER_AGENT},
            self.timeout, True, self.retries)
        try:
            return json.loads(payload)["access_token"]
        except (json.JSONDecodeError, KeyError) as exc:
            raise IntegrationError(
                f"Sentinel token response not understood (status {status})") from exc

    def notify(self, incidents, findings, run_uid):
        target = self._enabled("slack")
        if target:
            selected = eligible(incidents, target.get("min_severity", "high"))
            if selected or target.get("always", False):
                self._deliver("slack", "POST",
                              self._secret(target["webhook_url"], "slack"),
                              json.dumps(slack_message(selected, findings, run_uid)),
                              self._json_headers())
        target = self._enabled("teams")
        if target:
            selected = eligible(incidents, target.get("min_severity", "high"))
            if selected or target.get("always", False):
                self._deliver("teams", "POST",
                              self._secret(target["webhook_url"], "teams"),
                              json.dumps(teams_message(selected, findings, run_uid)),
                              self._json_headers())
        target = self._enabled("webhook")
        if target:
            self._deliver("webhook", "POST",
                          self._secret(target["url"], "webhook"),
                          json.dumps({"run_uid": run_uid,
                                      "findings": len(findings),
                                      "incidents": incidents}, sort_keys=True),
                          self._json_headers(target.get("headers", {})))
        return self.log

    def open_cases(self, incidents):
        target = self._enabled("jira")
        if target:
            for incident in eligible(incidents, target.get("min_severity",
                                                           "critical")):
                headers = self._json_headers({"Authorization": _basic(
                    self._secret(target["email"], "jira"),
                    self._secret(target["api_token"], "jira"))})
                self._deliver("jira", "POST",
                              f"{target['url'].rstrip('/')}/rest/api/3/issue",
                              json.dumps(jira_issue(
                                  incident, target["project_key"],
                                  target.get("issue_type", "Task"),
                                  target.get("labels", ["detection-lab"]))),
                              headers)
        target = self._enabled("servicenow")
        if target:
            for incident in eligible(incidents, target.get("min_severity",
                                                           "critical")):
                headers = self._json_headers({
                    "Accept": "application/json",
                    "Authorization": _basic(
                        self._secret(target["user"], "servicenow"),
                        self._secret(target["password"], "servicenow"))})
                table = target.get("table", "sn_si_incident")
                self._deliver("servicenow", "POST",
                              f"https://{target['instance']}.service-now.com"
                              f"/api/now/table/{table}",
                              json.dumps(servicenow_record(
                                  incident, target.get("assignment_group",
                                                       "Security Operations"))),
                              headers)
        return self.log
