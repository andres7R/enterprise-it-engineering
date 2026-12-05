"""CVSS and SSVC correctness tests."""
import unittest
from datetime import date

import cvss
import ssvc

# Vectors with published scores, used as the implementation's ground truth.
PUBLISHED = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N": 4.3,
    "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.0,
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
    "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L": 1.8,
    "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0.0,
}


class Base(unittest.TestCase):
    def test_published_vectors(self):
        for vector, expected in PUBLISHED.items():
            self.assertEqual(cvss.base_score(cvss.parse(vector)), expected,
                             vector)

    def test_no_impact_scores_zero(self):
        self.assertEqual(cvss.base_score(cvss.parse(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")), 0.0)

    def test_roundup_matches_the_specification(self):
        self.assertEqual(cvss.roundup(4.02), 4.1)
        self.assertEqual(cvss.roundup(4.0), 4.0)
        self.assertEqual(cvss.roundup(0.0), 0.0)
        self.assertEqual(cvss.roundup(8.9999), 9.0)

    def test_severity_bands(self):
        self.assertEqual(cvss.severity(9.8), "critical")
        self.assertEqual(cvss.severity(7.0), "high")
        self.assertEqual(cvss.severity(6.9), "medium")
        self.assertEqual(cvss.severity(0.1), "low")
        self.assertEqual(cvss.severity(0.0), "none")

    def test_v30_is_accepted(self):
        self.assertEqual(cvss.base_score(cvss.parse(
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")), 9.8)


class Parsing(unittest.TestCase):
    def test_unknown_metric_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:Q")

    def test_invalid_value_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_duplicate_metric_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_missing_base_metric_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")

    def test_unsupported_version_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P")

    def test_empty_vector_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse("")

    def test_cve_identifier_validation(self):
        self.assertTrue(cvss.valid_cve("CVE-2026-90001"))
        self.assertTrue(cvss.valid_cve("cve-2026-1234"))
        self.assertFalse(cvss.valid_cve("GHSA-xxxx-yyyy"))
        self.assertFalse(cvss.valid_cve("CVE-26-1"))


class TemporalAndEnvironmental(unittest.TestCase):
    BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    def test_official_fix_lowers_the_temporal_score(self):
        metrics = cvss.parse(self.BASE + "/E:F/RL:O/RC:C")
        self.assertEqual(cvss.temporal_score(metrics), 9.1)

    def test_unproven_exploit_lowers_further(self):
        metrics = cvss.parse(self.BASE + "/E:U/RL:O/RC:C")
        self.assertLess(cvss.temporal_score(metrics), 9.1)

    def test_low_requirements_lower_the_environmental_score(self):
        high = cvss.environmental_score(cvss.parse(
            self.BASE + "/CR:H/IR:H/AR:H"))
        low = cvss.environmental_score(cvss.parse(self.BASE + "/CR:L/IR:L/AR:L"))
        self.assertGreater(high, low)
        self.assertEqual(high, 9.8)

    def test_modified_attack_vector_changes_the_score(self):
        remote = cvss.environmental_score(cvss.parse(self.BASE))
        local = cvss.environmental_score(cvss.parse(self.BASE + "/MAV:L"))
        self.assertGreater(remote, local)

    def test_nomenclature_reports_which_groups_were_used(self):
        self.assertEqual(cvss.nomenclature(cvss.parse(self.BASE)), "CVSS-B")
        self.assertEqual(cvss.nomenclature(cvss.parse(self.BASE + "/E:F")),
                         "CVSS-BT")
        self.assertEqual(cvss.nomenclature(cvss.parse(self.BASE + "/CR:H")),
                         "CVSS-BE")
        self.assertEqual(cvss.nomenclature(
            cvss.parse(self.BASE + "/E:F/CR:H")), "CVSS-BTE")

    def test_requirements_are_appended_without_duplication(self):
        once = cvss.apply_requirements(self.BASE, "H", "H", "H")
        twice = cvss.apply_requirements(once, "L", "L", "L")
        self.assertEqual(once, twice)
        self.assertEqual(once.count("CR:"), 1)

    def test_score_reports_what_it_computed(self):
        result = cvss.score(self.BASE + "/CR:L/IR:L/AR:L")
        self.assertTrue(result["scored"])
        self.assertEqual(result["base"], 9.8)
        self.assertLess(result["environmental"], result["base"])
        self.assertEqual(result["score"], result["environmental"])


class Version40(unittest.TestCase):
    VECTOR = ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
              "SC:N/SI:N/SA:N")

    def test_vector_parses_and_validates(self):
        metrics = cvss.parse(self.VECTOR)
        self.assertEqual(metrics["_version"], "4.0")
        self.assertEqual(cvss.nomenclature(metrics), "CVSS-B")

    def test_threat_metric_changes_nomenclature(self):
        self.assertEqual(cvss.nomenclature(cvss.parse(self.VECTOR + "/E:A")),
                         "CVSS-BT")

    def test_invalid_v40_metric_rejected(self):
        with self.assertRaises(cvss.CvssError):
            cvss.parse(self.VECTOR + "/VX:H")

    def test_scoring_is_refused_without_the_official_table(self):
        result = cvss.score(self.VECTOR)
        self.assertFalse(result["scored"])
        self.assertIn("MacroVector", result["note"])

    def test_no_impact_v40_scores_zero(self):
        vector = ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/"
                  "SC:N/SI:N/SA:N")
        self.assertEqual(cvss.base_score(cvss.parse(vector)), 0.0)

    def test_supplied_table_enables_scoring(self):
        metrics = cvss.parse(self.VECTOR)
        macrovector = cvss._v40_macrovector(metrics)
        cvss.load_v40_table({macrovector: 9.3})
        try:
            self.assertEqual(cvss.base_score(metrics), 9.3)
        finally:
            cvss._V40_TABLE.clear()


class Ssvc(unittest.TestCase):
    METRICS = cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    LOCAL = cvss.parse("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L")

    def test_kev_membership_means_active_exploitation(self):
        self.assertEqual(ssvc.exploitation(kev=True, epss=0.0), "active")

    def test_high_epss_is_capability_not_activity(self):
        self.assertEqual(ssvc.exploitation(kev=False, epss=0.9), "poc")

    def test_low_epss_is_none(self):
        self.assertEqual(ssvc.exploitation(kev=False, epss=0.001), "none")

    def test_mission_takes_the_stronger_signal(self):
        self.assertEqual(ssvc.mission_wellbeing("low", "internet"), "high")
        self.assertEqual(ssvc.mission_wellbeing("critical", "isolated"), "high")
        self.assertEqual(ssvc.mission_wellbeing("low", "isolated"), "low")

    def test_technical_impact(self):
        self.assertEqual(ssvc.technical_impact(self.METRICS), "total")
        self.assertEqual(ssvc.technical_impact(self.LOCAL), "partial")
        self.assertEqual(ssvc.technical_impact({}), "partial")

    def test_automatability_is_derived_from_the_vector(self):
        remote = ssvc.assess(criticality="low", exposure="internal",
                             cvss_metrics=self.METRICS,
                             discovered=date(2026, 12, 1))
        local = ssvc.assess(criticality="low", exposure="internal",
                            cvss_metrics=self.LOCAL,
                            discovered=date(2026, 12, 1))
        self.assertEqual(remote["decision_points"]["automatable"], "yes")
        self.assertEqual(local["decision_points"]["automatable"], "no")

    def test_exploited_high_mission_is_always_act(self):
        result = ssvc.assess(criticality="critical", exposure="internet",
                             kev=True, cvss_metrics=self.LOCAL,
                             discovered=date(2026, 12, 1))
        self.assertEqual(result["outcome"], "Act")

    def test_isolated_unexploited_is_tracked(self):
        result = ssvc.assess(criticality="low", exposure="isolated",
                             kev=False, epss=0.0001,
                             cvss_metrics=self.METRICS,
                             discovered=date(2026, 12, 1))
        self.assertIn(result["outcome"], ("Track", "Track*"))

    def test_kev_due_date_overrides_the_sla(self):
        result = ssvc.assess(criticality="high", exposure="internet", kev=True,
                             cvss_metrics=self.METRICS,
                             discovered=date(2026, 12, 1),
                             kev_due="2026-12-09")
        self.assertEqual(result["due_date"], "2026-12-09")
        self.assertEqual(result["sla_days"], "per KEV catalogue")

    def test_vector_round_trip(self):
        points = {"exploitation": "active", "automatable": "yes",
                  "technical_impact": "total", "mission_wellbeing": "high"}
        vector = ssvc.vector(points, "Act", date(2026, 12, 5))
        self.assertEqual(vector,
                         "SSVCv2/E:A/A:Y/T:T/M:H/D:Act/2026-12-05/")

    def test_invalid_decision_point_rejected(self):
        with self.assertRaises(ssvc.SsvcError):
            ssvc.validate({"exploitation": "maybe", "automatable": "yes",
                           "technical_impact": "total",
                           "mission_wellbeing": "high"})

    def test_missing_decision_point_rejected(self):
        with self.assertRaises(ssvc.SsvcError):
            ssvc.validate({"exploitation": "none"})

    def test_external_tree_overrides_the_lab_policy(self):
        tree = {"active|yes|total|high": "Track"}
        result = ssvc.decide({"exploitation": "active", "automatable": "yes",
                              "technical_impact": "total",
                              "mission_wellbeing": "high"}, tree)
        self.assertEqual(result["outcome"], "Track")
        self.assertEqual(result["policy"], "external tree")

    def test_external_tree_gap_is_an_error_not_a_default(self):
        with self.assertRaises(ssvc.SsvcError):
            ssvc.decide({"exploitation": "none", "automatable": "no",
                         "technical_impact": "partial",
                         "mission_wellbeing": "low"}, {"a|b|c|d": "Track"})


if __name__ == "__main__":
    unittest.main()
