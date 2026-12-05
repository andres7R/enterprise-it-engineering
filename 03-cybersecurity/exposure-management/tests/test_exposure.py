"""Ingest, enrichment, scheduling and output tests, plus the end-to-end CLI."""
import csv
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

import delivery
import exposure
import exposure_management
import feeds
import remediation

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
TODAY = date(2026, 12, 5)


def assess(**overrides):
    args = ["assess",
            "--scanner", str(EX / "scanner-export.csv"),
            "--sbom", str(EX / "sbom.cdx.json"),
            "--assets", str(EX / "assets.json"),
            "--exceptions", str(EX / "exceptions.json"),
            "--cache", str(EX / "feed-cache"),
            "--today", "2026-12-05"]
    for key, value in overrides.items():
        args += [f"--{key.replace('_', '-')}"] + ([] if value is True
                                                  else [str(value)])
    return args


class Ingest(unittest.TestCase):
    def test_scanner_export_loads(self):
        rows = exposure.load_scanner_csv(EX / "scanner-export.csv")
        self.assertEqual(len(rows), 16)
        self.assertTrue(all(row["cve"].startswith("CVE-") for row in rows))

    def test_header_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("host,cve\nsrv,CVE-2026-90001\n", encoding="utf-8")
            with self.assertRaises(exposure.ExposureError):
                exposure.load_scanner_csv(path)

    def test_non_cve_identifier_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            header = ",".join(exposure.SCANNER_FIELDS)
            path.write_text(header + "\nsrv,,NOT-A-CVE,t,,,,,,,,,\n",
                            encoding="utf-8")
            with self.assertRaises(exposure.ExposureError):
                exposure.load_scanner_csv(path)

    def test_asset_inventory_validation(self):
        assets = exposure.load_assets(EX / "assets.json")
        self.assertIn("srv-web-01", assets)
        self.assertTrue(assets["srv-web-01"]["internet_facing"])
        self.assertFalse(assets["srv-db-01"]["internet_facing"])

    def test_unknown_criticality_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "assets.json"
            path.write_text('{"h": {"criticality": "extreme"}}',
                            encoding="utf-8")
            with self.assertRaises(exposure.ExposureError):
                exposure.load_assets(path)

    def test_unregistered_host_gets_defaults_not_an_exception(self):
        context = exposure.asset_context({}, "srv-unknown")
        self.assertEqual(context["criticality"], "medium")
        self.assertTrue(context["unregistered"])

    def test_sbom_findings_resolve_cve_from_osv_aliases(self):
        osv = json.loads((EX / "feed-cache" / "osv.json").read_text())
        detail = json.loads((EX / "feed-cache" / "osv-detail.json").read_text())
        rows, packages = exposure.load_sbom_findings(
            EX / "sbom.cdx.json", osv, detail, "billing-api")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["host"] == "billing-api" for row in rows))
        self.assertIn("CVE-2026-90016", {row["cve"] for row in rows})
        self.assertEqual(len(packages), 3)

    def test_exception_expiry_split(self):
        active, expired = exposure.load_exceptions(EX / "exceptions.json", TODAY)
        self.assertEqual([entry["id"] for entry in active], ["EXC-2026-014"])
        self.assertEqual([entry["id"] for entry in expired], ["EXC-2026-009"])

    def test_malformed_exception_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "exc.json"
            path.write_text('[{"id": "X"}]', encoding="utf-8")
            with self.assertRaises(exposure.ExposureError):
                exposure.load_exceptions(path, TODAY)


class Enrichment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assets = exposure.load_assets(EX / "assets.json")
        cls.rows = exposure.load_scanner_csv(EX / "scanner-export.csv")
        cache = EX / "feed-cache"
        cls.kev = json.loads((cache / "kev.json").read_text())
        cls.epss = json.loads((cache / "epss.json").read_text())
        cls.nvd = json.loads((cache / "nvd.json").read_text())
        active, cls.expired = exposure.load_exceptions(EX / "exceptions.json",
                                                       TODAY)
        cls.records = exposure.enrich(cls.rows, cls.assets, cls.kev, cls.epss,
                                      cls.nvd, today=TODAY, exceptions=active)
        cls.by_key = {(r["host"], r["cve"]): r for r in cls.records}

    def test_asset_requirements_reach_the_vector(self):
        record = self.by_key[("srv-db-01", "CVE-2026-90003")]
        self.assertIn("CR:H", record["cvss"]["vector"])
        # No exploitation signal for this CVE, so only the environmental
        # group was supplied: the nomenclature must say so.
        self.assertEqual(record["cvss"]["nomenclature"], "CVSS-BE")
        exploited = self.by_key[("dc-01", "CVE-2026-90004")]
        self.assertEqual(exploited["cvss"]["nomenclature"], "CVSS-BTE")

    def test_missing_vector_is_taken_from_nvd(self):
        record = self.by_key[("srv-app-01", "CVE-2026-90006")]
        self.assertTrue(record["cvss"]["vector"])
        self.assertIsNotNone(record["cvss"]["base"])

    def test_v40_vector_is_parsed_but_not_scored(self):
        record = self.by_key[("srv-app-01", "CVE-2026-90007")]
        self.assertEqual(record["cvss"]["version"], "4.0")
        self.assertIsNone(record["cvss"]["base"])
        self.assertIn("MacroVector", record["cvss"]["note"])
        # Without a numeric score the item is still prioritized, because the
        # decision rests on exploitation, exposure and mission, not on CVSS.
        self.assertEqual(record["ssvc"]["outcome"], "Act")
        self.assertIn("E:A", record["cvss"]["vector"])

    def test_kev_drives_active_exploitation_and_the_due_date(self):
        record = self.by_key[("dc-01", "CVE-2026-90004")]
        self.assertEqual(record["ssvc"]["decision_points"]["exploitation"],
                         "active")
        self.assertEqual(record["due_date"], "2026-10-16")
        self.assertEqual(record["status"], "overdue")

    def test_moderate_severity_can_outrank_critical(self):
        urgent = self.by_key[("srv-web-01", "CVE-2026-90001")]
        severe = self.by_key[("srv-lab-07", "CVE-2026-90002")]
        self.assertLess(urgent["cvss"]["base"], 7.0)
        self.assertGreaterEqual(severe["cvss"]["base"], 9.0)
        self.assertEqual(urgent["ssvc"]["outcome"], "Act")
        self.assertIn(severe["ssvc"]["outcome"], ("Track", "Track*"))
        self.assertLess(urgent["rank"], severe["rank"])

    def test_exception_marks_risk_accepted(self):
        record = self.by_key[("srv-web-02", "CVE-2026-90010")]
        self.assertEqual(record["status"], "risk accepted")
        self.assertEqual(record["exception"]["id"], "EXC-2026-014")

    def test_expired_exception_is_not_applied(self):
        record = self.by_key[("srv-file-02", "CVE-2026-90011")]
        self.assertNotEqual(record["status"], "risk accepted")
        self.assertIsNone(record["exception"])

    def test_duplicate_instances_are_collapsed(self):
        doubled = self.rows + self.rows
        records = exposure.enrich(doubled, self.assets, self.kev, self.epss,
                                  self.nvd, today=TODAY)
        self.assertEqual(len(records), len(self.rows))

    def test_enrichment_is_deterministic(self):
        again = exposure.enrich(list(reversed(self.rows)), self.assets,
                                self.kev, self.epss, self.nvd, today=TODAY)
        self.assertEqual([r["id"] for r in again], [r["id"] for r in
                                                    exposure.enrich(
                                                        self.rows, self.assets,
                                                        self.kev, self.epss,
                                                        self.nvd, today=TODAY)])

    def test_degraded_feeds_do_not_stop_the_assessment(self):
        records = exposure.enrich(self.rows, self.assets, None, None, None,
                                  today=TODAY)
        self.assertEqual(len(records), len(self.rows))
        self.assertTrue(all(not r["kev"] for r in records))
        self.assertTrue(all(r["epss"]["score"] == 0 for r in records))

    def test_cwe_is_carried_from_nvd(self):
        record = self.by_key[("srv-web-02", "CVE-2026-90010")]
        self.assertEqual(record["cwe"], ["CWE-79"])


class Metrics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assets = exposure.load_assets(EX / "assets.json")
        rows = exposure.load_scanner_csv(EX / "scanner-export.csv")
        cache = EX / "feed-cache"
        active, _ = exposure.load_exceptions(EX / "exceptions.json", TODAY)
        cls.records = exposure.enrich(
            rows, assets,
            json.loads((cache / "kev.json").read_text()),
            json.loads((cache / "epss.json").read_text()),
            json.loads((cache / "nvd.json").read_text()),
            today=TODAY, exceptions=active)
        cls.computed = exposure.metrics(cls.records, TODAY)

    def test_disagreement_metrics_are_populated(self):
        self.assertTrue(self.computed["severe_but_deferred"])
        self.assertTrue(self.computed["moderate_but_urgent"])

    def test_risk_accepted_items_leave_the_actionable_count(self):
        self.assertEqual(self.computed["actionable"],
                         self.computed["instances"]
                         - self.computed["risk_accepted"])

    def test_aging_buckets_sum_to_actionable(self):
        self.assertEqual(sum(self.computed["aging"].values()),
                         self.computed["actionable"])

    def test_sla_compliance_is_consistent_with_overdue(self):
        actionable = self.computed["actionable"]
        expected = round(100 * (actionable - self.computed["overdue"])
                         / actionable, 1)
        self.assertEqual(self.computed["sla_compliance_pct"], expected)

    def test_unregistered_assets_are_reported(self):
        self.assertIn("srv-shadow-99", self.computed["unregistered_assets"])

    def test_unscored_epss_is_counted_not_assumed_low(self):
        self.assertGreater(self.computed["epss_unscored"], 0)

    def test_waves_group_by_patch_group_and_window(self):
        plan = exposure.waves(self.records)
        self.assertTrue(plan)
        for wave in plan:
            self.assertTrue(wave["hosts"])
            self.assertLessEqual(len(wave["hosts"]), 5)
            self.assertTrue(wave["earliest_due"])
        self.assertEqual([w["earliest_due"] for w in plan],
                         sorted(w["earliest_due"] for w in plan))

    def test_wave_host_cap_splits_batches(self):
        plan = exposure.waves(self.records, max_hosts=1)
        self.assertTrue(all(len(wave["hosts"]) == 1 for wave in plan))

    def test_risk_accepted_items_are_not_scheduled(self):
        scheduled = {identifier for wave in exposure.waves(self.records)
                     for identifier in wave["record_ids"]}
        accepted = {r["id"] for r in self.records
                    if r["status"] == "risk accepted"}
        self.assertEqual(scheduled & accepted, set())

    def test_burndown_decreases(self):
        points = exposure.burndown(self.records, TODAY)
        remaining = [point["remaining"] for point in points]
        self.assertEqual(remaining, sorted(remaining, reverse=True))


class Outputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assets = exposure.load_assets(EX / "assets.json")
        rows = exposure.load_scanner_csv(EX / "scanner-export.csv")
        cache = EX / "feed-cache"
        active, _ = exposure.load_exceptions(EX / "exceptions.json", TODAY)
        cls.records = exposure.enrich(
            rows, assets,
            json.loads((cache / "kev.json").read_text()),
            json.loads((cache / "epss.json").read_text()),
            json.loads((cache / "nvd.json").read_text()),
            today=TODAY, exceptions=active)
        cls.plan = exposure.waves(cls.records)

    def test_vex_is_valid_cyclonedx(self):
        vex = remediation.cyclonedx_vex(self.records)
        self.assertEqual(vex["bomFormat"], "CycloneDX")
        self.assertEqual(vex["specVersion"], "1.6")
        self.assertTrue(vex["serialNumber"].startswith("urn:uuid:"))
        for entry in vex["vulnerabilities"]:
            self.assertTrue(entry["id"].startswith("CVE-"))
            self.assertIn(entry["analysis"]["state"],
                          ("exploitable", "in_triage"))
            self.assertTrue(entry["affects"])

    def test_accepted_risk_is_will_not_fix_not_not_affected(self):
        vex = remediation.cyclonedx_vex(self.records)
        entry = next(v for v in vex["vulnerabilities"]
                     if v["id"] == "CVE-2026-90010")
        self.assertEqual(entry["analysis"]["state"], "exploitable")
        self.assertEqual(entry["analysis"]["response"], ["will_not_fix"])
        self.assertIn("EXC-2026-014", entry["analysis"]["detail"])

    def test_kev_properties_are_carried_into_vex(self):
        vex = remediation.cyclonedx_vex(self.records)
        entry = next(v for v in vex["vulnerabilities"]
                     if v["id"] == "CVE-2026-90004")
        names = {prop["name"] for prop in entry["properties"]}
        self.assertIn("cisa:kev:known_ransomware", names)

    def test_playbook_is_conservative(self):
        by_id = {record["id"]: record for record in self.records}
        playbook = remediation.ansible_playbook(self.plan[0], by_id)
        self.assertIn("serial: 1", playbook)
        self.assertIn("allow_reboot: false", playbook)
        self.assertIn("max_fail_percentage: 0", playbook)
        self.assertIn("Review before running", playbook)

    def test_jira_payload_is_valid_adf(self):
        payload = remediation.jira_payload(self.plan[0], "VULN")
        description = payload["fields"]["description"]
        self.assertEqual(description["type"], "doc")
        for node in description["content"]:
            self.assertTrue(node["content"][0]["text"])
        self.assertEqual(payload["fields"]["duedate"],
                         self.plan[0]["earliest_due"])

    def test_csv_is_injection_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "findings.csv"
            remediation.write_csv(path, self.records)
            with path.open(encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), len(self.records))
            for row in rows:
                for value in row.values():
                    self.assertFalse(value.startswith(("=", "+", "@")))

    def test_plan_declares_its_limitations(self):
        computed = exposure.metrics(self.records, TODAY)
        text = remediation.markdown_plan(self.records, self.plan, computed,
                                         [], [], TODAY)
        self.assertIn("## Limitations", text)
        self.assertIn("Where severity and priority disagree", text)


class Delivery(unittest.TestCase):
    CONFIG = {"slack": {"enabled": True, "webhook_url": "${env:SLACK}"},
              "jira": {"enabled": True, "url": "https://x.atlassian.net",
                       "project_key": "VULN", "email": "${env:MAIL}",
                       "api_token": "${env:TOKEN}"},
              "elastic": {"enabled": True, "url": "https://es.example:9200",
                          "index": "exposure", "min_outcome": "Attend",
                          "auth": {"type": "api_key", "value": "${env:ES}"}}}

    def test_unknown_target_rejected(self):
        with self.assertRaises(delivery.DeliveryError):
            delivery.Dispatcher({"pigeon": {"enabled": True}})

    def test_dry_run_sends_nothing(self):
        assets = exposure.load_assets(EX / "assets.json")
        rows = exposure.load_scanner_csv(EX / "scanner-export.csv")
        records = exposure.enrich(rows, assets, None, None, None, today=TODAY)
        computed = exposure.metrics(records, TODAY)
        plan = exposure.waves(records)
        dispatcher = delivery.Dispatcher(self.CONFIG, send=False, environ={})
        dispatcher.ship_findings(records)
        dispatcher.notify(computed, plan, "2026-12-05")
        dispatcher.open_waves([remediation.jira_payload(wave, "VULN")
                               for wave in plan])
        self.assertTrue(dispatcher.log)
        for entry in dispatcher.log:
            self.assertEqual(entry["status"], "skipped")
        self.assertTrue(dispatcher.warnings)

    def test_elastic_documents_are_ecs_shaped(self):
        assets = exposure.load_assets(EX / "assets.json")
        rows = exposure.load_scanner_csv(EX / "scanner-export.csv")
        records = exposure.enrich(rows, assets, None, None, None, today=TODAY)
        body = delivery.elastic_bulk(records[:2], "exposure")
        lines = body.strip().split("\n")
        self.assertEqual(len(lines), 4)
        document = json.loads(lines[1])
        self.assertIn("vulnerability", document)
        self.assertIn("host", document)
        self.assertIn("ssvc", document)

    def test_slack_summary_reports_the_disagreement(self):
        computed = {"by_outcome": {"Act": 3, "Attend": 1, "Track*": 2,
                                   "Track": 4},
                    "overdue": 2, "kev_instances": 5,
                    "sla_compliance_pct": 80.0, "internet_facing": 4,
                    "severe_but_deferred": ["a"], "moderate_but_urgent": ["b"]}
        payload = delivery.slack_summary(computed, [], "2026-12-05")
        self.assertIn("blocks", payload)
        self.assertTrue(payload["text"])


class Feeds(unittest.TestCase):
    def test_cache_is_authoritative_without_refresh(self):
        client = feeds.Feeds(EX / "feed-cache", refresh=False)
        self.assertEqual(client.kev()["count"], 4)
        self.assertEqual(client.log[0]["source"], "cache")

    def test_absent_cache_without_refresh_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = feeds.Feeds(tmp, refresh=False)
            with self.assertRaises(feeds.FeedError):
                client.kev()

    def test_status_reports_cache_age(self):
        client = feeds.Feeds(EX / "feed-cache", refresh=False)
        status = client.status()
        self.assertTrue(status)
        for entry in status:
            self.assertIn("age_days", entry)

    def test_kev_parser_rejects_unexpected_payload(self):
        client = feeds.Feeds(tempfile.mkdtemp(), refresh=True,
                             opener=lambda *a, **k: b"{}")
        client._http = lambda *a, **k: b"{}"
        with self.assertRaises(feeds.FeedError):
            client.kev()

    def test_epss_csv_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "epss.csv"
            path.write_text("#model_version:v2026.03.01\n"
                            "cve,epss,percentile\n"
                            "CVE-2026-90001,0.87421,0.99812\n",
                            encoding="utf-8")
            parsed = feeds.Feeds.epss_from_csv(path)
            self.assertEqual(parsed["count"], 1)
            self.assertIn("model_version", parsed["model_date"])
            self.assertEqual(parsed["records"]["CVE-2026-90001"]["epss"],
                             0.87421)


class Cli(unittest.TestCase):
    def test_assessment_writes_every_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            code = exposure_management.main(assess(output=output))
            self.assertEqual(code, 3)
            for name in ("findings.json", "findings.csv", "metrics.json",
                         "waves.json", "burndown.json", "vex.cdx.json",
                         "remediation-plan.md", "run-summary.json",
                         "jira-payloads.json"):
                self.assertTrue((output / name).exists(), name)
            self.assertTrue(list((output / "playbooks").glob("*.yml")))

    def test_assessment_is_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a", Path(tmp) / "b"
            exposure_management.main(assess(output=first))
            exposure_management.main(assess(output=second))
            self.assertEqual((first / "findings.json").read_text(),
                             (second / "findings.json").read_text())

    def test_reports_are_not_overwritten_silently(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            exposure_management.main(assess(output=output))
            self.assertEqual(exposure_management.main(assess(output=output)), 1)

    def test_missing_cache_without_require_feeds_degrades(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            code = exposure_management.main([
                "assess", "--scanner", str(EX / "scanner-export.csv"),
                "--assets", str(EX / "assets.json"),
                "--cache", str(Path(tmp) / "empty-cache"),
                "--output", str(output), "--today", "2026-12-05"])
            self.assertIn(code, (2, 3))
            summary = json.loads((output / "run-summary.json").read_text())
            self.assertTrue(any("error" in entry for entry in summary["feeds"]))

    def test_require_feeds_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(exposure_management.main([
                "assess", "--scanner", str(EX / "scanner-export.csv"),
                "--assets", str(EX / "assets.json"),
                "--cache", str(Path(tmp) / "empty"),
                "--output", str(Path(tmp) / "out"), "--require-feeds"]), 1)

    def test_sla_override_must_cover_every_outcome(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "sla.json"
            bad.write_text('{"Act": 1}', encoding="utf-8")
            self.assertEqual(exposure_management.main(
                assess(output=Path(tmp) / "out", sla=bad)), 1)

    def test_score_command(self):
        self.assertEqual(exposure_management.main([
            "score", "--vector",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "--criticality", "critical", "--exposure", "internet", "--kev",
            "--today", "2026-12-05"]), 0)

    def test_feeds_status_command(self):
        self.assertEqual(exposure_management.main([
            "feeds", "--cache", str(EX / "feed-cache"), "--status"]), 0)

    def test_feeds_refresh_requires_scanner_for_epss(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(exposure_management.main([
                "feeds", "--cache", tmp, "--refresh", "--feed", "epss"]), 1)

    def test_dry_run_delivery_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            exposure_management.main(assess(
                output=output, integrations=EX / "integrations.json",
                open_cases=True))
            log = json.loads((output / "delivery-log.json").read_text())
            self.assertEqual(log["mode"], "dry-run")
            self.assertEqual({entry["target"] for entry in log["deliveries"]},
                             {"elastic", "slack", "jira"})


if __name__ == "__main__":
    unittest.main()
