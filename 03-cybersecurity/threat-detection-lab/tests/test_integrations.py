"""Integration payload and routing tests. No socket is opened here."""
import json
import unittest

import integrations


def finding(severity="high", risk=80, rule_id="DET-0001"):
    return {
        "severity": severity.capitalize(), "risk_score": risk, "count": 3,
        "time": 1764936000000,
        "metadata": {"uid": f"uid-{rule_id}"},
        "finding_info": {"title": "Example finding", "uid": f"uid-{rule_id}"},
        "device": {"hostname": "srv-app-01"},
        "actor": {"user": {"name": "svc_backup"}},
        "src_endpoint": {"ip": "198.51.100.37"},
        "attacks": [{"technique": {"uid": "T1110.001", "name": "Password Guessing"},
                     "tactics": [{"uid": "TA0006", "name": "Credential Access"}]}],
        "unmapped": {"rule_id": rule_id, "first_seen": "2026-12-05T10:20:00Z",
                     "last_seen": "2026-12-05T10:21:00Z", "runbook": "RB-001",
                     "triage": "Check the source", "automation": "block_source_ip"},
    }


def incident(severity="Critical", risk=95):
    return {
        "incident_id": "INC-abcd1234", "entity": "198.51.100.37",
        "hosts": ["srv-app-01"], "users": ["svc_backup"],
        "risk_score": risk, "peak_finding_risk": risk, "finding_count": 2,
        "first_seen": "2026-12-05T10:20:00Z", "last_seen": "2026-12-05T10:21:00Z",
        "kill_chain": [{"uid": "TA0006", "name": "Credential Access"},
                       {"uid": "TA0001", "name": "Initial Access"}],
        "techniques": ["T1110.001", "T1078.003"], "severity": severity,
        "runbooks": ["RB-001"], "automations": ["block_source_ip"],
        "timeline": [{"ts": "2026-12-05T10:20:00Z", "rule_id": "DET-0001",
                      "title": "Brute force", "risk_score": 63,
                      "finding_uid": "uid-1"}],
    }


class SecretResolution(unittest.TestCase):
    def test_env_reference_resolved(self):
        self.assertEqual(
            integrations.resolve("${env:TOKEN}", {"TOKEN": "s3cret"}), "s3cret")

    def test_literal_passes_through(self):
        self.assertEqual(integrations.resolve("plain", {}), "plain")

    def test_missing_variable_is_an_error(self):
        with self.assertRaises(integrations.IntegrationError):
            integrations.resolve("${env:ABSENT}", {})

    def test_empty_variable_is_an_error(self):
        with self.assertRaises(integrations.IntegrationError):
            integrations.resolve("${env:TOKEN}", {"TOKEN": ""})

    def test_secret_headers_are_redacted(self):
        headers = integrations.redact({"Authorization": "Bearer abc",
                                       "Content-Type": "application/json"})
        self.assertEqual(headers["Authorization"], "***redacted***")
        self.assertEqual(headers["Content-Type"], "application/json")


class Routing(unittest.TestCase):
    def test_severity_floor_applies_per_target(self):
        records = [finding("low", 20), finding("high", 80),
                   finding("critical", 95)]
        self.assertEqual(len(integrations.eligible(records, "informational")), 3)
        self.assertEqual(len(integrations.eligible(records, "high")), 2)
        self.assertEqual(len(integrations.eligible(records, "critical")), 1)


class Payloads(unittest.TestCase):
    def test_elastic_bulk_pairs_action_and_document(self):
        body = integrations.elastic_bulk([finding(), finding(rule_id="DET-0002")],
                                         "ocsf-findings")
        lines = body.strip().split("\n")
        self.assertEqual(len(lines), 4)
        action = json.loads(lines[0])
        self.assertEqual(action["create"]["_index"], "ocsf-findings")
        self.assertEqual(action["create"]["_id"], "uid-DET-0001")
        json.loads(lines[1])

    def test_elastic_index_supports_date_patterns(self):
        body = integrations.elastic_bulk([finding()], "ocsf-%Y")
        self.assertNotIn("%Y", json.loads(body.split("\n")[0])["create"]["_index"])

    def test_splunk_hec_envelope(self):
        body = integrations.splunk_hec([finding()], "security", "ocsf:detection",
                                       "lab")
        record = json.loads(body)
        self.assertEqual(record["sourcetype"], "ocsf:detection")
        self.assertEqual(record["index"], "security")
        self.assertIn("event", record)
        self.assertIsInstance(record["time"], float)

    def test_sentinel_rows_are_flat(self):
        row, = integrations.sentinel_rows([finding()])
        self.assertEqual(row["RuleId"], "DET-0001")
        self.assertEqual(row["Techniques"], "T1110.001")
        json.loads(row["Finding"])

    def test_slack_blocks_are_valid_block_kit(self):
        payload = integrations.slack_message([incident()], [finding()], "run1234")
        self.assertEqual(payload["blocks"][0]["type"], "header")
        self.assertTrue(payload["text"])
        for block in payload["blocks"][1:]:
            self.assertIn(block["text"]["type"], ("mrkdwn", "plain_text"))

    def test_slack_handles_no_incidents(self):
        payload = integrations.slack_message([], [], "run1234")
        self.assertEqual(len(payload["blocks"]), 2)

    def test_teams_adaptive_card_shape(self):
        payload = integrations.teams_message([incident()], [finding()], "run1234")
        card = payload["attachments"][0]["content"]
        self.assertEqual(card["type"], "AdaptiveCard")
        self.assertTrue(card["body"])

    def test_jira_description_is_valid_adf(self):
        payload = integrations.jira_issue(incident(), "SOC", "Task", ["lab"])
        description = payload["fields"]["description"]
        self.assertEqual(description["type"], "doc")
        self.assertEqual(description["version"], 1)
        for node in description["content"]:
            self.assertEqual(node["type"], "paragraph")
            self.assertTrue(node["content"][0]["text"])
        self.assertIn("risk-95", payload["fields"]["labels"])

    def test_servicenow_maps_severity_to_impact(self):
        payload = integrations.servicenow_record(incident("Critical"), "SecOps")
        self.assertEqual(payload["impact"], "1")
        self.assertEqual(payload["correlation_id"], "INC-abcd1234")
        payload = integrations.servicenow_record(incident("Medium"), "SecOps")
        self.assertEqual(payload["impact"], "3")


class DispatcherBehaviour(unittest.TestCase):
    CONFIG = {
        "elastic": {"enabled": True, "url": "https://elastic.example:9200",
                    "index": "ocsf", "auth": {"type": "api_key",
                                              "value": "${env:ES_KEY}"},
                    "min_severity": "informational"},
        "slack": {"enabled": True, "webhook_url": "${env:SLACK}",
                  "min_severity": "high"},
        "jira": {"enabled": True, "url": "https://x.atlassian.net",
                 "project_key": "SOC", "email": "${env:JIRA_EMAIL}",
                 "api_token": "${env:JIRA_TOKEN}", "min_severity": "critical"},
    }

    def test_unknown_target_is_rejected(self):
        with self.assertRaises(integrations.IntegrationError):
            integrations.Dispatcher({"carrier_pigeon": {"enabled": True}})

    def test_dry_run_sends_nothing_and_warns_about_secrets(self):
        dispatcher = integrations.Dispatcher(self.CONFIG, send=False, environ={})
        dispatcher.ship_findings([finding()])
        dispatcher.notify([incident()], [finding()], "run1234")
        dispatcher.open_cases([incident()])
        self.assertTrue(dispatcher.log)
        for entry in dispatcher.log:
            self.assertEqual(entry["mode"], "dry-run")
            self.assertEqual(entry["status"], "skipped")
            self.assertNotIn("s3cret", json.dumps(entry))
        self.assertTrue(dispatcher.warnings)

    def test_dry_run_resolves_present_secrets_without_leaking_them(self):
        dispatcher = integrations.Dispatcher(
            self.CONFIG, send=False,
            environ={"ES_KEY": "s3cret", "SLACK": "https://hooks.example/x",
                     "JIRA_EMAIL": "a@b.c", "JIRA_TOKEN": "t0ken"})
        dispatcher.ship_findings([finding()])
        self.assertEqual(dispatcher.warnings, [])
        self.assertNotIn("s3cret", json.dumps(dispatcher.log))

    def test_disabled_target_is_skipped(self):
        config = {"elastic": dict(self.CONFIG["elastic"], enabled=False)}
        dispatcher = integrations.Dispatcher(config, send=False, environ={})
        dispatcher.ship_findings([finding()])
        self.assertEqual(dispatcher.log, [])

    def test_cases_respect_the_severity_floor(self):
        dispatcher = integrations.Dispatcher(self.CONFIG, send=False, environ={})
        dispatcher.open_cases([incident("Medium", 50)])
        self.assertEqual(dispatcher.log, [])
        dispatcher.open_cases([incident("Critical", 95)])
        self.assertEqual(len(dispatcher.log), 1)
        self.assertEqual(dispatcher.log[0]["target"], "jira")

    def test_nothing_is_delivered_when_no_finding_qualifies(self):
        dispatcher = integrations.Dispatcher(self.CONFIG, send=False, environ={})
        dispatcher.notify([incident("Low", 10)], [finding("low", 10)], "run")
        self.assertEqual(dispatcher.log, [])


if __name__ == "__main__":
    unittest.main()
