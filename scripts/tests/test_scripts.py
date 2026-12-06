"""Tests for the repository's own security and conformance tooling."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import secret_patterns  # noqa: E402
import secret_scan  # noqa: E402
import sbom  # noqa: E402
import validate_foundation  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class SecretScan(unittest.TestCase):
    def test_detects_a_planted_credential_without_printing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            value = "ghp_" + "Q" * 36
            (root / "leak.py").write_text(f'token = "{value}"\n',
                                          encoding="utf-8")
            findings, _ = secret_scan.scan(root, {"allowed_paths": [],
                                                  "accepted_findings": []})
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["kind"], "github_token")
            self.assertNotIn(value, json.dumps(findings))

    def test_declared_fixture_paths_are_skipped_with_a_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixtures").mkdir()
            (root / "fixtures" / "bad.json").write_text(
                '{"t": "ghp_' + "Q" * 36 + '"}', encoding="utf-8")
            baseline = {"allowed_paths": [{"path": "fixtures/*",
                                           "reason": "deliberate test data"}],
                        "accepted_findings": []}
            findings, skipped = secret_scan.scan(root, baseline)
            self.assertEqual(findings, [])
            self.assertEqual(skipped[0]["reason"], "deliberate test data")

    def test_accepted_fingerprints_are_honoured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            value = "glpat-" + "Z" * 20
            (root / "config.py").write_text(f'k = "{value}"\n',
                                            encoding="utf-8")
            findings, _ = secret_scan.scan(root, {"allowed_paths": [],
                                                  "accepted_findings": []})
            fingerprint = findings[0]["fingerprint"]
            known = secret_scan.accepted_fingerprints(
                {"accepted_findings": [{"fingerprint": fingerprint,
                                        "reason": "reviewed"}]})
            self.assertIn(fingerprint, known)

    def test_a_changed_value_reappears(self):
        first = secret_patterns.fingerprint("glpat-" + "Z" * 20)
        second = secret_patterns.fingerprint("glpat-" + "Y" * 20)
        self.assertNotEqual(first, second)

    def test_binary_and_oversized_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "image.png").write_bytes(b"\x89PNG" + b"\x00" * 100)
            (root / "big.txt").write_text("x" * (secret_scan.MAX_FILE_BYTES
                                                 + 1), encoding="utf-8")
            names = {path.name for path in secret_scan.candidate_files(root)}
            self.assertNotIn("image.png", names)
            self.assertNotIn("big.txt", names)

    def test_sarif_is_well_formed(self):
        findings = [{"kind": "github_token", "confidence": "high", "line": 3,
                     "fingerprint": "abc123abc123", "length": 40,
                     "entropy": 4.2, "path": "a/b.py"}]
        log = secret_scan.sarif(findings)
        self.assertEqual(log["version"], "2.1.0")
        run = log["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]
            ["region"]["startLine"], 3)

    def test_repository_is_clean(self):
        self.assertEqual(secret_scan.main(["--root", str(ROOT)]), 0)


class Sbom(unittest.TestCase):
    def test_repository_sbom_shape(self):
        document, unpinned = sbom.build(ROOT)
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.6")
        self.assertTrue(document["serialNumber"].startswith("urn:uuid:"))
        self.assertTrue(document["components"])
        self.assertEqual(unpinned, [])

    def test_every_implemented_project_is_a_component(self):
        document, _ = sbom.build(ROOT)
        names = {component["name"] for component in document["components"]}
        for project in ("threat-detection-lab", "exposure-management",
                        "pqc-readiness-auditor", "ai-agent-security-auditor"):
            self.assertIn(project, names)

    def test_dependency_graph_references_existing_components(self):
        document, _ = sbom.build(ROOT)
        refs = {component["bom-ref"] for component in document["components"]}
        refs.add(document["metadata"]["component"]["bom-ref"])
        for dependency in document["dependencies"]:
            self.assertIn(dependency["ref"], refs)
            for target in dependency["dependsOn"]:
                self.assertIn(target, refs)

    def test_unpinned_declarations_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("flask>=3.0\nurllib3==2.2.1\n",
                                                   encoding="utf-8")
            components, unpinned = sbom.declared_dependencies(root)
            self.assertEqual(len(components), 2)
            self.assertEqual([entry["name"] for entry in unpinned], ["flask"])

    def test_version_comes_from_the_changelog(self):
        self.assertRegex(sbom.repository_version(ROOT), r"^\d+\.\d+\.\d+$")


class Conformance(unittest.TestCase):
    def test_repository_is_conformant(self):
        result = validate_foundation.check(ROOT)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["domains"], 10)
        self.assertGreaterEqual(len(result["implemented_projects"]), 5)

    def test_a_broken_link_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "ROADMAP.md").write_text("# Roadmap\n",
                                                      encoding="utf-8")
            (root / "README.md").write_text("[x](missing.md)\n",
                                            encoding="utf-8")
            failures = validate_foundation.check(root)["failures"]
            self.assertTrue(any("broken link" in failure
                                for failure in failures))

    def test_roadmap_disagreement_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "ROADMAP.md").write_text(
                "# Roadmap\n\n## Cybersecurity\n\n- [ ] Something Else\n",
                encoding="utf-8")
            domain = root / "03-cybersecurity"
            domain.mkdir()
            (domain / "README.md").write_text(
                "# Cybersecurity\n\n- [ ] A Project\n", encoding="utf-8")
            failures = validate_foundation.check(root)["failures"]
            self.assertTrue(any("disagree" in failure for failure in failures))

    def test_implemented_project_must_be_documented_and_tested(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "ROADMAP.md").write_text(
                "# Roadmap\n\n## Cybersecurity\n\n"
                "- [x] [Thing](../03-cybersecurity/thing/README.md)\n",
                encoding="utf-8")
            domain = root / "03-cybersecurity"
            (domain / "thing").mkdir(parents=True)
            (domain / "README.md").write_text(
                "# Cybersecurity\n\n- [x] [Thing](thing/README.md)\n",
                encoding="utf-8")
            (domain / "thing" / "README.md").write_text("# Thing\n",
                                                        encoding="utf-8")
            failures = validate_foundation.check(root)["failures"]
            self.assertTrue(any("README.es.md" in failure
                                for failure in failures))
            self.assertTrue(any("tests/test_*.py" in failure
                                for failure in failures))

    def test_project_fixtures_are_not_git_ignored(self):
        """Regression: a blanket *.pem rule silently excluded the PQC
        auditor's certificate fixtures, so its suite passed locally and failed
        in CI with no obvious cause."""
        result = validate_foundation.check(ROOT)
        self.assertEqual([failure for failure in result["failures"]
                          if "excluded by .gitignore" in failure], [])

    def test_certificate_fixtures_reach_a_clone(self):
        tracked = validate_foundation.tracked_files(ROOT)
        self.assertIsNotNone(tracked)
        certs = [entry for entry in tracked
                 if entry.startswith("03-cybersecurity/pqc-readiness-auditor/"
                                     "examples/certs/")
                 and entry.endswith(".pem")]
        self.assertGreaterEqual(len(certs), 6)

    def test_no_private_keys_are_tracked(self):
        tracked = validate_foundation.tracked_files(ROOT) or set()
        for entry in tracked:
            self.assertFalse(entry.endswith((".key", ".pfx", ".p12")), entry)

    def test_checklist_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "README.md"
            path.write_text("- [x] [Done](a/README.md)\n- [ ] Planned\n",
                            encoding="utf-8")
            items = validate_foundation.parse_checklist(path)
            self.assertEqual(items, [("Done", True, "a/README.md"),
                                     ("Planned", False, "")])


class ToolingSmoke(unittest.TestCase):
    def test_every_script_runs_from_the_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            for argv in (
                    [sys.executable, str(ROOT / "scripts" /
                                         "validate_foundation.py"), "--json"],
                    [sys.executable, str(ROOT / "scripts" / "sbom.py"),
                     "--output", str(Path(tmp) / "sbom.json")],
                    [sys.executable, str(ROOT / "scripts" /
                                         "secret_scan.py")]):
                result = subprocess.run(argv, capture_output=True, timeout=180,
                                        cwd=str(ROOT))
                self.assertEqual(result.returncode, 0,
                                 f"{argv[1]}: {result.stderr.decode()[:400]}")


if __name__ == "__main__":
    unittest.main()
