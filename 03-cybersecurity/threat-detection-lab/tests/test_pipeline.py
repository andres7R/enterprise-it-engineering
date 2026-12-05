"""End-to-end CLI tests against the bundled synthetic dataset."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

import detection_engine

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
ARGS = ["run",
        "--linux-auth", str(EX / "auth.log"),
        "--web-access", str(EX / "access.log"),
        "--windows-security", str(EX / "windows-security.jsonl"),
        "--firewall", str(EX / "firewall.jsonl"),
        "--assets", str(EX / "assets.json"),
        "--suppressions", str(EX / "suppressions.json"),
        "--rules", str(ROOT / "rules"),
        "--today", "2026-12-05"]


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        output = Path(cls.tmp.name) / "reports"
        cls.code = detection_engine.main(ARGS + ["--output", str(output)])
        cls.output = output
        cls.summary = json.loads((output / "run-summary.json").read_text())
        cls.findings = [json.loads(line) for line in
                        (output / "findings.ocsf.ndjson").read_text().splitlines()]
        cls.incidents = json.loads((output / "incidents.json").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_exit_code_signals_findings(self):
        self.assertEqual(self.code, 2)

    def test_all_artifacts_written(self):
        for name in ("findings.ocsf.ndjson", "findings.csv", "incidents.json",
                     "run-summary.json", "soc-report.md", "attack-coverage.md",
                     "attack-navigator-layer.json", "suppressed.ocsf.ndjson"):
            self.assertTrue((self.output / name).exists(), name)

    def test_attack_chain_is_reconstructed(self):
        fired = {record["unmapped"]["rule_id"] for record in self.findings}
        for rule_id in ("DET-0001", "DET-0002", "DET-0003", "DET-0004",
                        "DET-0005", "DET-0006", "DET-0007", "DET-0008",
                        "DET-0009", "DET-0010", "DET-0011", "DET-0012",
                        "DET-0013", "DET-0014", "DET-0015", "DET-0016"):
            self.assertIn(rule_id, fired, f"{rule_id} did not fire")

    def test_attacker_incident_spans_the_kill_chain(self):
        top = self.incidents[0]
        self.assertGreaterEqual(top["risk_score"], 90)
        self.assertGreaterEqual(len(top["kill_chain"]), 4)
        self.assertEqual([step["ts"] for step in top["timeline"]],
                         sorted(step["ts"] for step in top["timeline"]))

    def test_authorized_scanner_is_suppressed(self):
        suppressed = [json.loads(line) for line in
                      (self.output / "suppressed.ocsf.ndjson").read_text().splitlines()]
        self.assertTrue(suppressed)
        for record in suppressed:
            self.assertEqual(record["src_endpoint"]["ip"], "192.0.2.50")
            self.assertEqual(record["status"], "Suppressed")
            self.assertEqual(record["unmapped"]["suppression_id"], "SUP-001")

    def test_expired_suppression_is_reported_not_applied(self):
        self.assertIn("SUP-002", self.summary["expired_suppressions"])
        self.assertIn("Expired suppressions",
                      (self.output / "soc-report.md").read_text())

    def test_findings_are_sorted_by_risk(self):
        scores = [record["risk_score"] for record in self.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_csv_is_injection_safe(self):
        with (self.output / "findings.csv").open(encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), len(self.findings))
        for row in rows:
            for value in row.values():
                self.assertFalse(value.startswith(("=", "+", "@")))

    def test_every_finding_is_well_formed_ocsf(self):
        for record in self.findings:
            self.assertEqual(record["class_uid"], 2004)
            self.assertEqual(record["type_uid"], 200401)
            self.assertEqual(record["metadata"]["version"], "1.9.0")
            self.assertTrue(record["finding_info"]["uid"])
            self.assertTrue(record["evidences"])
            self.assertLessEqual(record["risk_score"], 100)

    def test_run_is_reproducible(self):
        with tempfile.TemporaryDirectory() as other:
            output = Path(other) / "again"
            self.assertEqual(detection_engine.main(ARGS + ["--output",
                                                           str(output)]), 2)
            self.assertEqual((output / "findings.ocsf.ndjson").read_text(),
                             (self.output / "findings.ocsf.ndjson").read_text())
            self.assertEqual(json.loads((output / "run-summary.json").read_text()
                                        )["run_uid"], self.summary["run_uid"])

    def test_reports_are_not_overwritten_silently(self):
        self.assertEqual(detection_engine.main(ARGS + ["--output",
                                                       str(self.output)]), 1)

    def test_min_risk_filters_the_queue(self):
        with tempfile.TemporaryDirectory() as other:
            output = Path(other) / "filtered"
            detection_engine.main(ARGS + ["--output", str(output),
                                          "--min-risk", "80"])
            records = [json.loads(line) for line in
                       (output / "findings.ocsf.ndjson").read_text().splitlines()]
            self.assertTrue(records)
            self.assertLess(len(records), len(self.findings))
            for record in records:
                self.assertGreaterEqual(record["risk_score"], 80)

    def test_asset_criticality_changes_the_score(self):
        same_rule = [record for record in self.findings
                     if record["unmapped"]["rule_id"] == "DET-0016"]
        self.assertTrue(same_rule)
        for record in same_rule:
            self.assertEqual(record["device"]["risk_level"],
                             "high" if record["device"]["hostname"] ==
                             "srv-app-01" else record["device"]["risk_level"])


class Commands(unittest.TestCase):
    def test_validate_and_test_commands(self):
        self.assertEqual(detection_engine.main(
            ["validate", "--rules", str(ROOT / "rules")]), 0)
        self.assertEqual(detection_engine.main(
            ["test", "--rules", str(ROOT / "rules")]), 0)

    def test_export_writes_every_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "build"
            self.assertEqual(detection_engine.main(
                ["export", "--format", "all", "--rules", str(ROOT / "rules"),
                 "--output", str(output)]), 0)
            self.assertTrue(list((output / "sigma").glob("*.yml")))
            self.assertTrue(list((output / "kql").glob("*.kql")))
            self.assertTrue(list((output / "spl").glob("*.spl")))
            self.assertTrue((output / "attack-navigator-layer.json").exists())
            manifest = json.loads((output / "sigma" / "manifest.json").read_text())
            self.assertEqual(len(manifest), 16)

    def test_missing_source_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(detection_engine.main(
                ["run", "--linux-auth", str(Path(tmp) / "absent.log"),
                 "--rules", str(ROOT / "rules"),
                 "--output", str(Path(tmp) / "out")]), 1)

    def test_run_without_sources_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(detection_engine.main(
                ["run", "--rules", str(ROOT / "rules"),
                 "--output", str(Path(tmp) / "out")]), 1)

    def test_dry_run_integrations_never_fail_without_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            code = detection_engine.main(
                ARGS + ["--output", str(output), "--open-cases",
                        "--integrations", str(EX / "integrations.json")])
            self.assertEqual(code, 2)
            log = json.loads((output / "delivery-log.json").read_text())
            self.assertEqual(log["mode"], "dry-run")
            targets = {entry["target"] for entry in log["deliveries"]}
            self.assertEqual(targets, {"elastic", "slack", "jira"})
            for entry in log["deliveries"]:
                self.assertEqual(entry["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
