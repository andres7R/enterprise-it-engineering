"""Rule pack conformance, operator semantics and evaluation tests."""
import unittest
from pathlib import Path

import attack_coverage
import ocsf
import rules_lib
import sigma_export

ROOT = Path(__file__).resolve().parents[1]
RULES = rules_lib.load_rules(ROOT / "rules")


def event(**kw):
    base = {"time": 0, "ts": "", "class_uid": 3002, "class_name": "Authentication",
            "activity_name": "Logon", "source": "t", "line": 1, "raw": "r",
            "outcome": "unknown", "host.name": "", "actor.user": "",
            "target.user": "", "src_ip": "", "dst_ip": "", "dst_port": 0,
            "proto": "", "process.name": "", "process.cmdline": "",
            "file.path": "", "http.method": "", "http.path": "",
            "http.status": 0, "http.user_agent": "", "bytes_out": 0,
            "event_code": "", "message": ""}
    base.update(kw)
    return base


class PackConformance(unittest.TestCase):
    def test_every_rule_carries_fixtures(self):
        for rule in RULES:
            self.assertTrue(rule["tests"]["true_positive"], rule["id"])
            self.assertTrue(rule["tests"]["true_negative"], rule["id"])

    def test_fixtures_all_pass(self):
        failures = [r for r in rules_lib.self_test(RULES) if not r["passed"]]
        self.assertEqual(failures, [], f"{len(failures)} fixture failures")

    def test_identifiers_and_uuids_are_unique(self):
        self.assertEqual(len({r["id"] for r in RULES}), len(RULES))
        self.assertEqual(len({r["uuid"] for r in RULES}), len(RULES))

    def test_no_rule_maps_to_a_revoked_technique(self):
        for rule in RULES:
            for technique in rule["attack"]["techniques"]:
                self.assertNotIn(technique, rules_lib.REVOKED, rule["id"])

    def test_every_rule_has_response_guidance(self):
        for rule in RULES:
            self.assertTrue(rule["response"]["triage"].strip(), rule["id"])
            self.assertTrue(rule["false_positives"], rule["id"])

    def test_every_technique_has_a_readable_name(self):
        for rule in RULES:
            for technique in rule["attack"]["techniques"]:
                self.assertIn(technique, ocsf.TECHNIQUES, technique)

    def test_runbooks_referenced_by_rules_exist(self):
        available = {path.stem.upper() for path in
                     (ROOT / "docs" / "runbooks").glob("*.md")}
        referenced = {rule["response"]["runbook"] for rule in RULES
                      if rule["response"].get("runbook")}
        self.assertTrue(referenced)
        self.assertEqual(referenced - available, set(),
                         "rules reference runbooks that are not documented")


class Validation(unittest.TestCase):
    def _rule(self, **overrides):
        rule = {
            "id": "DET-9999", "uuid": "11111111-1111-4111-8111-111111111111",
            "title": "t", "description": "d", "status": "test",
            "author": "a", "date": "2026-01-01", "severity": "low",
            "confidence": "low", "logsource": {"product": "linux"},
            "attack": {"tactics": ["TA0006"], "techniques": ["T1110.001"]},
            "type": "match",
            "selection": [{"field": "outcome", "op": "eq", "value": "failure"}],
            "response": {"triage": "x"}, "false_positives": ["y"],
            "references": [], "tests": {"true_positive": [[event()]],
                                        "true_negative": [[event()]]}}
        rule.update(overrides)
        return rule

    def test_valid_rule_passes(self):
        self.assertTrue(rules_lib.validate_rule(self._rule()))

    def test_bad_identifier_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(id="DETECT-1"))

    def test_non_uuid4_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(uuid="not-a-uuid"))

    def test_unknown_operator_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(
                selection=[{"field": "a", "op": "approximately", "value": 1}]))

    def test_invalid_regex_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(
                selection=[{"field": "a", "op": "regex", "value": "("}]))

    def test_invalid_cidr_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(
                selection=[{"field": "a", "op": "cidr", "value": "10.0.0.0/64"}]))

    def test_revoked_technique_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(
                attack={"tactics": ["TA0005"], "techniques": ["T1562.001"]}))

    def test_threshold_requires_aggregate(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(type="threshold",
                                               group_by=["src_ip"]))

    def test_missing_fixtures_rejected(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(
                tests={"true_positive": [[event()]], "true_negative": []}))

    def test_sequence_needs_two_stages(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.validate_rule(self._rule(
                type="sequence",
                sequence={"join": ["src_ip"], "window_seconds": 60,
                          "stages": [{"name": "a", "selection": [
                              {"field": "outcome", "op": "eq",
                               "value": "failure"}]}]}))


class Operators(unittest.TestCase):
    def test_cidr_matching_and_version_safety(self):
        predicate = {"field": "src_ip", "op": "cidr", "value": "10.0.0.0/8"}
        self.assertTrue(rules_lib.test_predicate(
            event(**{"src_ip": "10.20.5.30"}), predicate))
        self.assertFalse(rules_lib.test_predicate(
            event(**{"src_ip": "198.51.100.1"}), predicate))
        self.assertFalse(rules_lib.test_predicate(
            event(**{"src_ip": "2001:db8::1"}), predicate))
        self.assertFalse(rules_lib.test_predicate(
            event(**{"src_ip": "not-an-ip"}), predicate))

    def test_case_sensitivity_is_explicit(self):
        self.assertFalse(rules_lib.test_predicate(
            event(**{"actor.user": "Root"}),
            {"field": "actor.user", "op": "eq", "value": "root"}))
        self.assertTrue(rules_lib.test_predicate(
            event(**{"actor.user": "Root"}),
            {"field": "actor.user", "op": "ieq", "value": "root"}))

    def test_list_values_are_disjunctions(self):
        self.assertTrue(rules_lib.test_predicate(
            event(**{"file.path": "/etc/sudoers"}),
            {"field": "file.path", "op": "in",
             "value": ["/etc/shadow", "/etc/sudoers"]}))

    def test_numeric_comparison_rejects_text(self):
        with self.assertRaises(rules_lib.RuleError):
            rules_lib.test_predicate(event(**{"http.path": "abc"}),
                                     {"field": "http.path", "op": "gt",
                                      "value": 1})

    def test_filters_subtract_from_selection(self):
        selection = [{"field": "process.name", "op": "eq", "value": "sudo"}]
        filters = [[{"field": "actor.user", "op": "eq", "value": "svc_cfgmgmt"}]]
        self.assertTrue(rules_lib.selects(
            event(**{"process.name": "sudo", "actor.user": "j.mendez"}),
            selection, filters))
        self.assertFalse(rules_lib.selects(
            event(**{"process.name": "sudo", "actor.user": "svc_cfgmgmt"}),
            selection, filters))


class Evaluation(unittest.TestCase):
    def test_dense_burst_is_one_finding_not_twelve(self):
        rule = next(r for r in RULES if r["id"] == "DET-0001")
        events = [event(time=i * 1000, outcome="failure",
                        **{"process.name": "sshd", "src_ip": "198.51.100.1",
                           "host.name": "h"}) for i in range(12)]
        hits = rules_lib.evaluate(rule, events)
        self.assertEqual(len(hits), 1)
        self.assertEqual(len(hits[0]["events"]), 12)

    def test_threshold_windows_do_not_overlap(self):
        rule = next(r for r in RULES if r["id"] == "DET-0001")
        events = [event(time=i * 50_000, outcome="failure",
                        **{"process.name": "sshd", "src_ip": "198.51.100.1",
                           "host.name": "h"}) for i in range(12)]
        hits = rules_lib.evaluate(rule, events)
        self.assertEqual(len(hits), 2)
        self.assertEqual(sum(len(h["events"]) for h in hits), 12)

    def test_threshold_respects_group_boundaries(self):
        rule = next(r for r in RULES if r["id"] == "DET-0001")
        events = []
        for index in range(10):
            events.append(event(time=index * 1000, outcome="failure",
                                **{"process.name": "sshd",
                                   "src_ip": f"198.51.100.{index}",
                                   "host.name": "h"}))
        self.assertEqual(rules_lib.evaluate(rule, events), [])

    def test_sequence_requires_order(self):
        rule = next(r for r in RULES if r["id"] == "DET-0002")
        failures = [event(time=i * 1000, outcome="failure",
                          **{"process.name": "sshd", "src_ip": "198.51.100.1",
                             "host.name": "h"}) for i in range(5)]
        success = event(time=9000, outcome="success",
                        **{"process.name": "sshd", "src_ip": "198.51.100.1",
                           "host.name": "h"})
        self.assertTrue(rules_lib.evaluate(rule, failures + [success]))
        early = dict(success, time=0)
        self.assertFalse(rules_lib.evaluate(
            rule, [early] + [dict(f, time=f["time"] + 10000) for f in failures]))

    def test_sequence_respects_window(self):
        rule = next(r for r in RULES if r["id"] == "DET-0002")
        failures = [event(time=i * 1000, outcome="failure",
                          **{"process.name": "sshd", "src_ip": "198.51.100.1",
                             "host.name": "h"}) for i in range(5)]
        late = event(time=5_000_000, outcome="success",
                     **{"process.name": "sshd", "src_ip": "198.51.100.1",
                        "host.name": "h"})
        self.assertFalse(rules_lib.evaluate(rule, failures + [late]))

    def test_first_seen_learns_before_it_alerts(self):
        rule = next(r for r in RULES if r["id"] == "DET-0016")
        learn = event(time=0, outcome="success",
                      **{"src_ip": "10.20.5.30", "actor.user": "a"})
        same = event(time=60_000, outcome="success",
                     **{"src_ip": "10.20.5.30", "actor.user": "a"})
        novel = event(time=5_000_000, outcome="success",
                      **{"src_ip": "198.51.100.1", "actor.user": "a"})
        self.assertFalse(rules_lib.evaluate(rule, [learn, same]))
        self.assertEqual(len(rules_lib.evaluate(rule, [learn, same, novel])), 1)

    def test_sum_aggregation(self):
        rule = next(r for r in RULES if r["id"] == "DET-0015")
        events = [event(time=i * 1000, class_uid=4001, outcome="allowed",
                        **{"src_ip": "10.20.5.30", "dst_ip": "203.0.113.77",
                           "bytes_out": 20_000_000}) for i in range(3)]
        self.assertTrue(rules_lib.evaluate(rule, events))
        internal = [dict(e, **{"dst_ip": "10.20.9.9"}) for e in events]
        self.assertFalse(rules_lib.evaluate(rule, internal))

    def test_evaluation_is_order_independent(self):
        rule = next(r for r in RULES if r["id"] == "DET-0001")
        events = [event(time=i * 1000, outcome="failure",
                        **{"process.name": "sshd", "src_ip": "198.51.100.1",
                           "host.name": "h"}) for i in range(6)]
        first = rules_lib.evaluate(rule, events)
        second = rules_lib.evaluate(rule, list(reversed(events)))
        self.assertEqual([h["key"] for h in first], [h["key"] for h in second])


class Scoring(unittest.TestCase):
    def test_asset_context_raises_risk(self):
        rule = next(r for r in RULES if r["id"] == "DET-0001")
        low = ocsf.risk_score(rule, {"criticality": "low",
                                     "exposure": "internal"})
        high = ocsf.risk_score(rule, {"criticality": "critical",
                                      "exposure": "internet"})
        self.assertLess(low, high)
        self.assertLessEqual(high, 100)

    def test_finding_is_valid_ocsf_detection_finding(self):
        rule = next(r for r in RULES if r["id"] == "DET-0006")
        hit = {"rule": rule, "key": ("srv-app-01", "j.mendez"),
               "events": [event(time=1000, class_uid=1007,
                                **{"host.name": "srv-app-01",
                                   "actor.user": "j.mendez",
                                   "file.path": "/etc/shadow",
                                   "process.name": "sudo"})],
               "detail": {}}
        record = ocsf.finding(hit, {"srv-app-01": {"criticality": "high",
                                                   "exposure": "dmz"}}, "run")
        self.assertEqual(record["class_uid"], 2004)
        self.assertEqual(record["category_uid"], 2)
        self.assertEqual(record["type_uid"],
                         record["class_uid"] * 100 + record["activity_id"])
        self.assertEqual(record["metadata"]["version"], "1.9.0")
        self.assertTrue(record["is_alert"])
        self.assertIn("finding_info", record)
        self.assertTrue(record["attacks"][0]["technique"]["name"])

    def test_findings_are_deterministic(self):
        rule = next(r for r in RULES if r["id"] == "DET-0006")
        hit = {"rule": rule, "key": ("h", "u"),
               "events": [event(time=1000, **{"host.name": "h"})],
               "detail": {}}
        first = ocsf.finding(hit, {}, "run")
        second = ocsf.finding(hit, {}, "run")
        self.assertEqual(first["metadata"]["uid"], second["metadata"]["uid"])


class Suppressions(unittest.TestCase):
    REGISTER = [{"id": "SUP-1", "rule_ids": ["DET-0011"],
                 "predicate": {"field": "src_ip", "op": "eq",
                               "value": "192.0.2.50"},
                 "reason": "r", "approved_by": "a", "expires": "2027-01-01"},
                {"id": "SUP-2", "rule_ids": "*",
                 "predicate": {"field": "src_ip", "op": "eq",
                               "value": "192.0.2.51"},
                 "reason": "r", "approved_by": "a", "expires": "2026-01-01"}]

    def test_expiry_split(self):
        from datetime import date
        active, expired = ocsf.validate_suppressions(self.REGISTER,
                                                     date(2026, 12, 5))
        self.assertEqual([e["id"] for e in active], ["SUP-1"])
        self.assertEqual([e["id"] for e in expired], ["SUP-2"])

    def test_malformed_register_rejected(self):
        with self.assertRaises(ocsf.SuppressionError):
            ocsf.validate_suppressions([{"id": "x"}], None)

    def test_scope_is_respected(self):
        rule = next(r for r in RULES if r["id"] == "DET-0012")
        hit = {"rule": rule, "key": ("192.0.2.50",),
               "events": [event(**{"src_ip": "192.0.2.50"})], "detail": {}}
        self.assertEqual(ocsf.suppressed_by(hit, self.REGISTER[:1]), "")


class Incidents(unittest.TestCase):
    def test_breadth_across_tactics_raises_incident_risk(self):
        rule_a = next(r for r in RULES if r["id"] == "DET-0001")
        rule_b = next(r for r in RULES if r["id"] == "DET-0012")
        hits = [{"rule": rule_a, "key": ("198.51.100.1", "h"),
                 "events": [event(time=1000, **{"src_ip": "198.51.100.1",
                                                "host.name": "h"})],
                 "detail": {}},
                {"rule": rule_b, "key": ("198.51.100.1", "h"),
                 "events": [event(time=2000, **{"src_ip": "198.51.100.1",
                                                "host.name": "h"})],
                 "detail": {}}]
        findings, _ = ocsf.build_findings(hits, {}, [], "run")
        incidents = ocsf.build_incidents(findings)
        self.assertEqual(len(incidents), 1)
        self.assertGreater(incidents[0]["risk_score"],
                           incidents[0]["peak_finding_risk"])
        self.assertEqual(len(incidents[0]["timeline"]), 2)

    def test_time_gap_splits_incidents(self):
        rule = next(r for r in RULES if r["id"] == "DET-0012")
        hits = [{"rule": rule, "key": ("198.51.100.1", "h"),
                 "events": [event(time=t, **{"src_ip": "198.51.100.1",
                                             "host.name": "h"})],
                 "detail": {}} for t in (1000, 90_000_000)]
        findings, _ = ocsf.build_findings(hits, {}, [], "run")
        self.assertEqual(len(ocsf.build_incidents(findings, 3600)), 2)


class Export(unittest.TestCase):
    def test_sigma_documents_have_unique_identifiers(self):
        import re
        files, _ = sigma_export.export(RULES)
        ids = []
        for text in files.values():
            ids += re.findall(r"^id: (\S+)$", text, re.M)
        self.assertEqual(len(ids), len(set(ids)))

    def test_derived_uuid_is_stable(self):
        first = sigma_export.derive_uuid("11111111-1111-4111-8111-111111111111",
                                         "correlation")
        second = sigma_export.derive_uuid("11111111-1111-4111-8111-111111111111",
                                          "correlation")
        self.assertEqual(first, second)
        self.assertRegex(first, rules_lib.UUID4)

    def test_translation_gaps_are_declared_not_hidden(self):
        _, manifest = sigma_export.export(RULES)
        partial = {entry["rule_id"] for entry in manifest
                   if not entry["sigma_complete"]}
        self.assertIn("DET-0015", partial)
        self.assertIn("DET-0016", partial)
        for entry in manifest:
            if not entry["sigma_complete"]:
                self.assertTrue(entry["limitation"])

    def test_correlation_types_match_the_rule_type(self):
        rule = next(r for r in RULES if r["id"] == "DET-0004")
        document = sigma_export.correlation_rule(rule)
        self.assertEqual(document["correlation"]["type"], "value_count")
        self.assertEqual(document["correlation"]["timespan"], "15m")
        rule = next(r for r in RULES if r["id"] == "DET-0002")
        self.assertEqual(sigma_export.correlation_rule(rule)["correlation"]["type"],
                         "temporal_ordered")

    def test_kql_and_spl_generate_for_supported_types(self):
        rule = next(r for r in RULES if r["id"] == "DET-0001")
        self.assertIn("summarize", sigma_export.to_kql(rule))
        self.assertIn("stats", sigma_export.to_spl(rule))

    def test_yaml_quotes_ambiguous_scalars(self):
        self.assertEqual(sigma_export._scalar("yes"), "'yes'")
        self.assertEqual(sigma_export._scalar("plain"), "plain")
        self.assertEqual(sigma_export._scalar("*wild"), "'*wild'")


class Coverage(unittest.TestCase):
    def test_tactic_edges_come_from_rules_not_merged_techniques(self):
        matrix = attack_coverage.by_tactic(RULES)
        self.assertIn("DET-0002", matrix["TA0001"]["rules"])
        self.assertNotIn("DET-0001", matrix["TA0001"]["rules"])

    def test_navigator_layer_shape(self):
        layer = attack_coverage.navigator_layer(RULES)
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"]["attack"], "19")
        self.assertTrue(layer["techniques"])
        for entry in layer["techniques"]:
            self.assertIn("techniqueID", entry)
            self.assertLessEqual(entry["score"], layer["gradient"]["maxValue"])

    def test_v19_split_is_modelled(self):
        self.assertEqual(rules_lib.TACTIC_NAMES["TA0005"], "Stealth")
        self.assertEqual(rules_lib.TACTIC_NAMES["TA0112"], "Defense Impairment")
        self.assertEqual(len(rules_lib.TACTICS), 15)

    def test_gaps_are_reported(self):
        summary = attack_coverage.summary(RULES)
        self.assertTrue(summary["gaps"])
        self.assertIn("## Declared gaps", attack_coverage.markdown(RULES))


if __name__ == "__main__":
    unittest.main()
