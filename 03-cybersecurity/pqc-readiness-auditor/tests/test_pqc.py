"""Certificate parsing, classification, exposure, CBOM and CLI tests."""
import glob
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

import cryptoscan
import delivery
import pqc
import pqc_audit

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
CERTS = sorted(glob.glob(str(EX / "certs" / "*.pem")))
TODAY = date(2026, 12, 5)


class DerParsing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assets, cls.errors = cryptoscan.scan_cert_files(CERTS)
        cls.by_cn = {asset["subject_cn"]: asset for asset in cls.assets}

    def test_every_fixture_parses(self):
        self.assertEqual(self.errors, [])
        self.assertEqual(len(self.assets), len(CERTS))

    def test_rsa_modulus_size(self):
        self.assertEqual(self.by_cn["legacy.lab.example"]["public_key"],
                         {"algorithm": "RSA",
                          "oid": "1.2.840.113549.1.1.1",
                          "size": 2048, "curve": ""})
        self.assertEqual(
            self.by_cn["ancient.lab.example"]["public_key"]["size"], 1024)

    def test_named_curves(self):
        self.assertEqual(self.by_cn["api.lab.example"]["public_key"]["curve"],
                         "secp256r1")
        self.assertEqual(self.by_cn["vpn.lab.example"]["public_key"]["size"],
                         384)

    def test_edwards_key(self):
        key = self.by_cn["modern.lab.example"]["public_key"]
        self.assertEqual(key["algorithm"], "Ed25519")
        self.assertEqual(key["size"], 255)

    def test_signature_algorithms(self):
        self.assertEqual(
            self.by_cn["ancient.lab.example"]["signature_algorithm"],
            "SHA1-RSA")
        self.assertEqual(self.by_cn["api.lab.example"]["signature_algorithm"],
                         "SHA256-ECDSA")

    def test_subject_alt_names(self):
        self.assertEqual(self.by_cn["legacy.lab.example"]["subject_alt_names"],
                         ["legacy.lab.example", "www.legacy.lab.example"])

    def test_validity_is_parsed_as_utc(self):
        asset = self.by_cn["legacy.lab.example"]
        self.assertTrue(asset["not_after"].endswith("Z"))
        self.assertLess(asset["not_before"], asset["not_after"])

    def test_self_signed_detection(self):
        self.assertTrue(all(asset["self_signed"] for asset in self.assets))

    def test_truncated_der_is_rejected(self):
        der = Path(CERTS[0]).read_bytes()
        with self.assertRaises(cryptoscan.ScanError):
            cryptoscan.parse_certificate(der[:40])

    def test_garbage_is_rejected_not_guessed(self):
        with self.assertRaises(cryptoscan.ScanError):
            cryptoscan.parse_certificate(b"not a certificate at all")

    def test_missing_file_is_reported_not_raised(self):
        assets, errors = cryptoscan.scan_cert_files(["/nonexistent.pem"])
        self.assertEqual(assets, [])
        self.assertEqual(len(errors), 1)

    def test_oid_decoding(self):
        self.assertEqual(cryptoscan._oid(b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"),
                         "1.2.840.113549.1.1.1")


class Discovery(unittest.TestCase):
    def test_ssh_config_directives(self):
        assets, errors = cryptoscan.scan_ssh_config(
            [EX / "ssh" / "sshd_config", EX / "ssh" / "ssh_config"])
        self.assertEqual(errors, [])
        directives = {asset["directive"] for asset in assets}
        self.assertIn("KexAlgorithms", directives)
        self.assertIn("Ciphers", directives)
        hybrid = [asset for asset in assets
                  if asset["directive"] == "KexAlgorithms"
                  and any("mlkem" in alg for alg in asset["algorithms"])]
        self.assertTrue(hybrid)

    def test_comments_and_blank_lines_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sshd_config"
            path.write_text("# KexAlgorithms broken\n\nCiphers aes256-ctr\n",
                            encoding="utf-8")
            assets, _ = cryptoscan.scan_ssh_config([path])
            self.assertEqual(len(assets), 1)
            self.assertEqual(assets[0]["directive"], "Ciphers")

    def test_source_scan_finds_primitives_with_evidence(self):
        hits, stats = cryptoscan.scan_source(EX / "source")
        self.assertTrue(hits)
        self.assertGreater(stats["files_scanned"], 1)
        primitives = {hit["primitive"] for hit in hits}
        self.assertIn("RSA", primitives)
        self.assertIn("MD5", primitives)
        self.assertIn("ML-KEM", primitives)
        for hit in hits:
            self.assertTrue(hit["evidence"])
            self.assertGreater(hit["line"], 0)

    def test_source_scan_rejects_a_missing_path(self):
        with self.assertRaises(cryptoscan.ScanError):
            cryptoscan.scan_source("/nonexistent/tree")

    def test_tls_scan_refuses_without_authorization(self):
        with self.assertRaises(cryptoscan.ScanError):
            cryptoscan.scan_tls(["localhost:443"], authorized=False)

    def test_tls_scan_reports_unreachable_targets(self):
        endpoints, errors = cryptoscan.scan_tls(["127.0.0.1:1"], timeout=0.3,
                                                authorized=True)
        self.assertEqual(endpoints, [])
        self.assertEqual(len(errors), 1)

    def test_tls_scan_rejects_an_invalid_port(self):
        endpoints, errors = cryptoscan.scan_tls(["host:notaport"],
                                                authorized=True)
        self.assertEqual(endpoints, [])
        self.assertIn("invalid port", errors[0]["error"])


class Classification(unittest.TestCase):
    def test_quantum_vulnerable_families(self):
        for name in ("RSA", "ECDSA", "ECDH", "DSA", "DH", "Ed25519",
                     "X25519"):
            self.assertEqual(
                pqc.classify_algorithm(name)["quantum_status"],
                "quantum-vulnerable", name)

    def test_post_quantum_standards(self):
        for name, level in (("ML-KEM-768", 3), ("ML-DSA-87", 5),
                            ("SLH-DSA", 1)):
            record = pqc.classify_algorithm(name)
            self.assertEqual(record["quantum_status"], "quantum-safe")
            self.assertEqual(record["nist_quantum_security_level"], level)

    def test_hybrid_is_distinguished_from_pure_pqc(self):
        self.assertEqual(
            pqc.classify_algorithm("mlkem768x25519-sha256")["quantum_status"],
            "quantum-safe hybrid")
        self.assertEqual(
            pqc.classify_algorithm("ML-KEM-768")["quantum_status"],
            "quantum-safe")

    def test_configuration_identifiers_resolve(self):
        for name in ("diffie-hellman-group14-sha256", "ecdh-sha2-nistp256",
                     "ssh-rsa", "rsa-sha2-512", "curve25519-sha256"):
            self.assertEqual(
                pqc.classify_algorithm(name)["quantum_status"],
                "quantum-vulnerable", name)

    def test_broken_primitives_are_not_called_quantum_vulnerable(self):
        for name in ("MD5", "SHA-1", "3DES", "RC4"):
            record = pqc.classify_algorithm(name)
            self.assertEqual(record["classical_status"], "broken")
            self.assertEqual(record["quantum_status"], "not a quantum concern")

    def test_undersized_keys_are_flagged_classically(self):
        record = pqc.classify_algorithm("RSA", 1024)
        self.assertEqual(record["classical_status"], "below current minimum")
        self.assertIn("2048", record["reason"])

    def test_symmetric_primitives_are_quantum_resistant(self):
        self.assertIn("quantum-resistant",
                      pqc.classify_algorithm("AES-256")["quantum_status"])

    def test_deprecation_dates_come_from_ir_8547(self):
        record = pqc.classify_algorithm("RSA", 2048)
        self.assertEqual(record["deprecated_after"], "2030-12-31")
        self.assertEqual(record["disallowed_after"], "2035-12-31")


class Mosca(unittest.TestCase):
    def test_long_lived_data_is_already_late(self):
        result = pqc.mosca(10, 2.5, 2035, TODAY)
        self.assertTrue(result["already_late"])
        self.assertGreater(result["exposure_years"], 0)

    def test_short_lived_data_is_within_tolerance(self):
        result = pqc.mosca(1, 1, 2035, TODAY)
        self.assertFalse(result["already_late"])
        self.assertLess(result["exposure_years"], 0)

    def test_latest_safe_start_is_reported(self):
        result = pqc.mosca(5, 2, 2035, TODAY)
        self.assertEqual(result["latest_safe_start_year"], 2028.0)

    def test_horizon_is_configurable(self):
        early = pqc.mosca(5, 2, 2030, TODAY)
        late = pqc.mosca(5, 2, 2040, TODAY)
        self.assertGreater(early["exposure_years"], late["exposure_years"])


class Assessment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        certificates, _ = cryptoscan.scan_cert_files(CERTS)
        ssh, _ = cryptoscan.scan_ssh_config(
            [EX / "ssh" / "sshd_config", EX / "ssh" / "ssh_config"])
        hits, _ = cryptoscan.scan_source(EX / "source")
        cls.report = pqc.assess(certificates, [], ssh, hits,
                                policy=json.loads(
                                    (EX / "policy.json").read_text()),
                                today=TODAY)
        cls.waves = pqc.migration_plan(cls.report)
        cls.cbom = pqc.cbom(cls.report)

    def test_findings_are_ordered_by_severity(self):
        order = [pqc.SEVERITY_ORDER[f["severity"]]
                 for f in self.report["findings"]]
        self.assertEqual(order, sorted(order))

    def test_sha1_certificate_is_critical(self):
        titles = [f["title"] for f in self.report["findings"]
                  if f["severity"] == "critical"]
        self.assertTrue(any("SHA1-RSA" in title for title in titles))

    def test_ssh_without_hybrid_is_flagged(self):
        titles = [f["title"] for f in self.report["findings"]]
        self.assertIn("SSH key exchange offers no post-quantum or hybrid group",
                      titles)

    def test_hybrid_capable_policy_is_credited(self):
        self.assertTrue(self.report["summary"]["hybrid_capable_policies"])

    def test_readiness_denominator_excludes_policy_lines(self):
        summary = self.report["summary"]
        self.assertEqual(summary["assets_in_scope_for_readiness"],
                         summary["quantum_vulnerable_assets"]
                         + summary["quantum_safe_assets"])

    def test_certificate_outliving_2030_is_flagged(self):
        titles = [f["title"] for f in self.report["findings"]]
        self.assertIn("Certificate validity crosses the 2030 deprecation",
                      titles)

    def test_deadlines_carry_days_remaining(self):
        for entry in self.report["deadlines"]:
            self.assertIn("days_remaining", entry)
            self.assertIn("source", entry)

    def test_immediate_wave_holds_only_exploitable_findings(self):
        now = next(w for w in self.waves if w["wave_id"] == "WAVE-NOW")
        for finding in now["findings"]:
            self.assertEqual(finding["severity"], "critical")

    def test_every_finding_lands_in_a_wave(self):
        scheduled = sum(wave["finding_count"] for wave in self.waves)
        self.assertEqual(scheduled, len(self.report["findings"]))

    def test_cbom_is_valid_cyclonedx_with_crypto_assets(self):
        self.assertEqual(self.cbom["bomFormat"], "CycloneDX")
        self.assertEqual(self.cbom["specVersion"], "1.6")
        self.assertTrue(self.cbom["components"])
        kinds = set()
        for component in self.cbom["components"]:
            self.assertEqual(component["type"], "cryptographic-asset")
            kinds.add(component["cryptoProperties"]["assetType"])
        self.assertIn("algorithm", kinds)
        self.assertIn("certificate", kinds)

    def test_cbom_dependencies_link_certificates_to_algorithms(self):
        refs = {component["bom-ref"] for component in self.cbom["components"]}
        self.assertTrue(self.cbom["dependencies"])
        for dependency in self.cbom["dependencies"]:
            self.assertIn(dependency["ref"], refs)
            for target in dependency["dependsOn"]:
                self.assertIn(target, refs)

    def test_cbom_records_quantum_security_level(self):
        algorithms = [c for c in self.cbom["components"]
                      if c["cryptoProperties"]["assetType"] == "algorithm"]
        self.assertTrue(algorithms)
        for component in algorithms:
            properties = component["cryptoProperties"]["algorithmProperties"]
            self.assertIn("nistQuantumSecurityLevel", properties)

    def test_markdown_declares_limitations(self):
        text = pqc.markdown(self.report, self.waves, self.cbom)
        self.assertIn("## Limitations", text)
        self.assertIn("not a prediction", text)

    def test_prometheus_metrics_are_well_formed(self):
        text = delivery.prometheus_textfile(self.report)
        self.assertIn("# TYPE pqc_readiness_ratio gauge", text)
        for line in text.splitlines():
            if line and not line.startswith("#"):
                self.assertRegex(line, r"^[a-z_]+(\{[^}]*\})? -?[\d.]+$")

    def test_assessment_is_deterministic(self):
        certificates, _ = cryptoscan.scan_cert_files(CERTS)
        ssh, _ = cryptoscan.scan_ssh_config(
            [EX / "ssh" / "sshd_config", EX / "ssh" / "ssh_config"])
        hits, _ = cryptoscan.scan_source(EX / "source")
        again = pqc.assess(certificates, [], ssh, hits, today=TODAY)
        self.assertEqual([f["id"] for f in again["findings"]],
                         [f["id"] for f in pqc.assess(certificates, [], ssh,
                                                      hits,
                                                      today=TODAY)["findings"]])


class Cli(unittest.TestCase):
    def _args(self, output, **extra):
        args = ["audit", "--certs", str(EX / "certs" / "*.pem"),
                "--ssh-config", str(EX / "ssh" / "sshd_config"),
                "--ssh-config", str(EX / "ssh" / "ssh_config"),
                "--source", str(EX / "source"),
                "--policy", str(EX / "policy.json"),
                "--output", str(output), "--today", "2026-12-05"]
        for key, value in extra.items():
            args += [f"--{key.replace('_', '-')}"] + ([] if value is True
                                                      else [str(value)])
        return args

    def test_audit_writes_every_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            self.assertEqual(pqc_audit.main(self._args(output)), 3)
            for name in ("pqc-readiness.md", "inventory.json", "cbom.cdx.json",
                         "migration-waves.json", "run-summary.json",
                         "metrics.prom", "findings.csv"):
                self.assertTrue((output / name).exists(), name)

    def test_reports_are_not_overwritten_silently(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            pqc_audit.main(self._args(output))
            self.assertEqual(pqc_audit.main(self._args(output)), 1)

    def test_empty_discovery_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pqc_audit.main(
                ["audit", "--output", str(Path(tmp) / "out")]), 1)

    def test_unmatched_glob_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pqc_audit.main(
                ["audit", "--certs", str(Path(tmp) / "*.pem"),
                 "--output", str(Path(tmp) / "out")]), 1)

    def test_classify_command(self):
        self.assertEqual(pqc_audit.main(
            ["classify", "--algorithm", "RSA", "--size", "2048"]), 0)

    def test_deadlines_command(self):
        self.assertEqual(pqc_audit.main(["deadlines", "--today",
                                         "2026-12-05"]), 0)

    def test_tls_scan_requires_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pqc_audit.main(
                ["scan-tls", "--target", "127.0.0.1:1",
                 "--output", str(Path(tmp) / "out")]), 1)

    def test_dry_run_delivery(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            pqc_audit.main(self._args(
                output, integrations=EX / "integrations.json",
                open_cases=True))
            log = json.loads((output / "delivery-log.json").read_text())
            self.assertEqual(log["mode"], "dry-run")
            self.assertEqual({entry["target"] for entry in log["deliveries"]},
                             {"slack", "elastic", "jira"})
            for entry in log["deliveries"]:
                self.assertEqual(entry["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
