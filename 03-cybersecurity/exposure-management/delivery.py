"""Outbound delivery for the exposure programme.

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
USER_AGENT = "exposure-management/1.0 (+https://github.com/andres7R)"
OUTCOME_RANK = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}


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


def slack_summary(computed, plan, run_label):
    """Programme status for the channel that owns remediation."""
    worst = plan[0] if plan else None
    text = (f"Exposure assessment {run_label}: {computed['by_outcome']['Act']} "
            f"to act now, {computed['overdue']} overdue, "
            f"{computed['kev_instances']} in CISA KEV")
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": text[:150]}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*Act now*\n{computed['by_outcome']['Act']}"},
            {"type": "mrkdwn", "text": f"*Attend*\n{computed['by_outcome']['Attend']}"},
            {"type": "mrkdwn", "text": f"*Overdue*\n{computed['overdue']}"},
            {"type": "mrkdwn", "text": f"*SLA*\n{computed['sla_compliance_pct']}%"},
            {"type": "mrkdwn", "text": f"*In KEV*\n{computed['kev_instances']}"},
            {"type": "mrkdwn", "text":
                f"*Internet facing*\n{computed['internet_facing']}"}]},
        {"type": "section", "text": {"type": "mrkdwn", "text": (
            f"Severity and priority disagree on "
            f"{len(computed['severe_but_deferred'])} high-CVSS items that can "
            f"wait and {len(computed['moderate_but_urgent'])} moderate items "
            f"that cannot.")}},
    ]
    if worst:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": (
            f"Next wave *{worst['wave_id']}* · {len(worst['hosts'])} hosts · "
            f"{len(worst['cves'])} CVEs · due {worst['earliest_due']}")}})
    return {"text": text, "blocks": blocks}


def teams_summary(computed, plan, run_label):
    facts = [{"title": "Act now", "value": str(computed["by_outcome"]["Act"])},
             {"title": "Overdue", "value": str(computed["overdue"])},
             {"title": "In CISA KEV", "value": str(computed["kev_instances"])},
             {"title": "SLA", "value": f"{computed['sla_compliance_pct']}%"}]
    body = [{"type": "TextBlock", "size": "Large", "weight": "Bolder",
             "text": f"Exposure assessment {run_label}"},
            {"type": "FactSet", "facts": facts}]
    if plan:
        body.append({"type": "TextBlock", "wrap": True, "text":
                     f"Next wave {plan[0]['wave_id']} due "
                     f"{plan[0]['earliest_due']}"})
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"type": "AdaptiveCard", "version": "1.4", "body": body,
                    "$schema": "http://adaptivecards.io/schemas/"
                               "adaptive-card.json"}}]}


def elastic_bulk(records, index):
    stamp = datetime.now(timezone.utc).strftime(index) if "%" in index else index
    lines = []
    for record in records:
        lines.append(json.dumps({"create": {"_index": stamp,
                                            "_id": record["id"]}},
                                sort_keys=True))
        lines.append(json.dumps({
            "@timestamp": record["first_detected"],
            "vulnerability": {"id": record["cve"],
                              "severity": record["cvss"]["severity"],
                              "score": {"base": record["cvss"]["base"],
                                        "environmental":
                                            record["cvss"]["environmental"]},
                              "enumeration": "CVE",
                              "description": record["title"]},
            "host": {"name": record["host"], "ip": record["ip"]},
            "epss": record["epss"], "kev": bool(record["kev"]),
            "ssvc": {"outcome": record["ssvc"]["outcome"],
                     "vector": record["ssvc"]["vector"]},
            "due_date": record["due_date"], "status": record["status"],
            "asset": record["asset"], "age_days": record["age_days"],
        }, sort_keys=True))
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

    def ship_findings(self, records):
        target = self._enabled("elastic")
        if not target:
            return self.log
        floor = OUTCOME_RANK[target.get("min_outcome", "Track")]
        selected = [r for r in records
                    if OUTCOME_RANK[r["ssvc"]["outcome"]] <= floor]
        if not selected:
            return self.log
        headers = self._headers({"Content-Type": "application/x-ndjson"})
        auth = target.get("auth", {})
        if auth.get("type") == "api_key":
            headers["Authorization"] = \
                f"ApiKey {self._secret(auth['value'], 'elastic')}"
        elif auth.get("type") == "basic":
            headers["Authorization"] = _basic(
                self._secret(auth["user"], "elastic"),
                self._secret(auth["value"], "elastic"))
        self._deliver("elastic", "POST",
                      f"{target['url'].rstrip('/')}/_bulk",
                      elastic_bulk(selected, target.get("index",
                                                        "exposure-findings")),
                      headers)
        return self.log

    def notify(self, computed, plan, run_label):
        target = self._enabled("slack")
        if target:
            self._deliver("slack", "POST",
                          self._secret(target["webhook_url"], "slack"),
                          json.dumps(slack_summary(computed, plan, run_label)),
                          self._headers())
        target = self._enabled("teams")
        if target:
            self._deliver("teams", "POST",
                          self._secret(target["webhook_url"], "teams"),
                          json.dumps(teams_summary(computed, plan, run_label)),
                          self._headers())
        target = self._enabled("webhook")
        if target:
            self._deliver("webhook", "POST",
                          self._secret(target["url"], "webhook"),
                          json.dumps({"run": run_label, "metrics": computed,
                                      "waves": plan}, sort_keys=True),
                          self._headers(target.get("headers", {})))
        return self.log

    def open_waves(self, payloads):
        target = self._enabled("jira")
        if target:
            headers = self._headers({"Authorization": _basic(
                self._secret(target["email"], "jira"),
                self._secret(target["api_token"], "jira"))})
            for payload in payloads:
                self._deliver("jira", "POST",
                              f"{target['url'].rstrip('/')}/rest/api/3/issue",
                              json.dumps(payload), headers)
        target = self._enabled("servicenow")
        if target:
            headers = self._headers({
                "Accept": "application/json",
                "Authorization": _basic(
                    self._secret(target["user"], "servicenow"),
                    self._secret(target["password"], "servicenow"))})
            table = target.get("table", "change_request")
            for payload in payloads:
                fields = payload["fields"]
                self._deliver(
                    "servicenow", "POST",
                    f"https://{target['instance']}.service-now.com"
                    f"/api/now/table/{table}",
                    json.dumps({"short_description": fields["summary"],
                                "description": json.dumps(fields["description"]),
                                "category": "Patching",
                                "assignment_group": target.get(
                                    "assignment_group", "Platform"),
                                "start_date": fields.get("duedate", "")}),
                    headers)
        return self.log
