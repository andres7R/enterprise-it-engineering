"""Per-core licensing, ratio and consolidation planning tests."""
import json
import tempfile
import unittest
from pathlib import Path

import capacity
import consolidation
import licensing
import report

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
POLICY = json.loads((EX / "licensing.json").read_text())


def host(identifier, sockets, cores_per_socket, ram=524288, disk=4000):
    return {"id": identifier, "sockets": sockets,
            "cores_per_socket": cores_per_socket,
            "vcpu": sockets * cores_per_socket, "ram_mib": ram,
            "storage_gib": disk}


class Policy(unittest.TestCase):
    def test_defaults_are_filled(self):
        policy = licensing.load_policy(None)
        self.assertEqual(policy["min_cores_per_cpu"], 16)
        self.assertEqual(policy["cost_per_core_term"], 0.0)

    def test_bundled_policy_loads(self):
        policy = licensing.load_policy(POLICY)
        self.assertEqual(policy["target_vcpu_per_core"], 6)
        self.assertTrue(policy["notes"])

    def test_unknown_key_rejected(self):
        with self.assertRaises(licensing.LicensingError):
            licensing.load_policy({"discount_pct": 10})

    def test_negative_values_rejected(self):
        for bad in ({"min_cores_per_cpu": 0}, {"minimum_order_cores": -1},
                    {"cost_per_core_term": -5}, {"target_vcpu_per_core": -2}):
            with self.assertRaises(licensing.LicensingError, msg=bad):
                licensing.load_policy(bad)

    def test_booleans_are_not_integers(self):
        with self.assertRaises(licensing.LicensingError):
            licensing.load_policy({"min_cores_per_cpu": True})

    def test_empty_term_rejected(self):
        with self.assertRaises(licensing.LicensingError):
            licensing.load_policy({"term": "  "})


class CoreCounting(unittest.TestCase):
    def setUp(self):
        self.policy = licensing.load_policy({"min_cores_per_cpu": 16,
                                             "cost_per_core_term": 100.0})

    def test_populated_socket_bills_its_cores(self):
        entry = licensing.host_licence(host("big", 2, 24), self.policy)
        self.assertEqual(entry["licensed_cores"], 48)
        self.assertEqual(entry["minimum_padding"], 0)

    def test_underpopulated_socket_bills_the_minimum(self):
        entry = licensing.host_licence(host("small", 2, 8), self.policy)
        self.assertEqual(entry["physical_cores"], 16)
        self.assertEqual(entry["licensed_cores"], 32)
        self.assertEqual(entry["minimum_padding"], 16)

    def test_single_socket_at_the_minimum(self):
        entry = licensing.host_licence(host("one", 1, 16), self.policy)
        self.assertEqual(entry["licensed_cores"], 16)

    def test_absent_topology_is_assumed_and_declared(self):
        entry = licensing.host_licence(
            {"id": "legacy", "vcpu": 40, "ram_mib": 1, "storage_gib": 1},
            self.policy)
        self.assertTrue(entry["topology_assumed"])
        self.assertEqual(entry["sockets"], 1)
        self.assertEqual(entry["licensed_cores"], 40)

    def test_cluster_totals_and_cost(self):
        hosts = [host("a", 2, 24), host("b", 2, 8)]
        position = licensing.cluster_licence(hosts, self.policy)
        self.assertEqual(position["physical_cores"], 64)
        self.assertEqual(position["licensed_cores"], 80)
        self.assertEqual(position["minimum_padding_cores"], 16)
        self.assertEqual(position["cost_per_term"], 8000.0)

    def test_order_minimum_floors_the_bill(self):
        policy = licensing.load_policy({"min_cores_per_cpu": 16,
                                        "minimum_order_cores": 144,
                                        "cost_per_core_term": 100.0})
        position = licensing.cluster_licence([host("a", 2, 24)], policy)
        self.assertEqual(position["licensed_cores"], 48)
        self.assertEqual(position["billable_cores"], 144)
        self.assertTrue(position["order_minimum_applied"])

    def test_order_minimum_can_erase_a_saving(self):
        policy = licensing.load_policy({"min_cores_per_cpu": 16,
                                        "minimum_order_cores": 200,
                                        "cost_per_core_term": 10.0})
        hosts = [host("a", 2, 24), host("b", 2, 24)]
        result = licensing.savings(hosts, [], policy, ["b"])
        self.assertEqual(result["cores_released"], 0)
        self.assertTrue(result["order_minimum_blocks_saving"])

    def test_removal_releases_the_whole_host_licence(self):
        hosts = [host("a", 2, 24), host("b", 2, 8)]
        result = licensing.savings(hosts, [], self.policy, ["b"])
        self.assertEqual(result["cores_released"], 32)
        self.assertEqual(result["cost_avoided_per_term"], 3200.0)


class Ratio(unittest.TestCase):
    def setUp(self):
        self.policy = licensing.load_policy({"target_vcpu_per_core": 6})
        self.hosts = [host("a", 2, 24), host("b", 2, 24)]
        self.vms = [{"id": f"vm{i}", "host": "a" if i < 10 else "b",
                     "vcpu": 12, "ram_mib": 1024, "storage_gib": 10}
                    for i in range(20)]

    def test_cluster_ratio(self):
        result = licensing.ratio(self.hosts, self.vms, self.policy)
        self.assertEqual(result["physical_cores"], 96)
        self.assertEqual(result["allocated_vcpu"], 240)
        self.assertEqual(result["vcpu_per_core"], 2.5)
        self.assertTrue(result["within_target"])

    def test_removal_raises_the_ratio(self):
        result = licensing.ratio(self.hosts, self.vms, self.policy, ["b"])
        self.assertEqual(result["vcpu_per_core"], 5.0)
        self.assertTrue(result["within_target"])

    def test_breaching_the_target_is_reported(self):
        policy = licensing.load_policy({"target_vcpu_per_core": 4})
        result = licensing.ratio(self.hosts, self.vms, policy, ["b"])
        self.assertFalse(result["within_target"])
        self.assertLess(result["releasable_cores_at_target"], 0)

    def test_releasable_cores_at_target(self):
        result = licensing.ratio(self.hosts, self.vms, self.policy)
        # 240 allocated vCPU needs 40 cores at a 6:1 target, so 56 of the 96
        # physical cores could be released.
        self.assertEqual(result["releasable_cores_at_target"], 56)

    def test_vms_on_removed_hosts_still_count(self):
        result = licensing.ratio(self.hosts, self.vms, self.policy, ["b"])
        self.assertEqual(result["allocated_vcpu"], 240)
        self.assertEqual(result["vcpu_pending_placement"], 120)

    def test_no_target_means_no_verdict(self):
        result = licensing.ratio(self.hosts, self.vms,
                                 licensing.load_policy(None))
        self.assertIsNone(result["within_target"])
        self.assertIsNone(result["releasable_cores_at_target"])


class Topology(unittest.TestCase):
    def test_inconsistent_topology_is_rejected(self):
        data = {"hosts": [{"id": "a", "sockets": 2, "cores_per_socket": 24,
                           "vcpu": 40, "ram_mib": 1024, "storage_gib": 10}],
                "vms": [{"id": "v", "host": "a", "vcpu": 1, "ram_mib": 1,
                         "storage_gib": 1}]}
        with self.assertRaises(ValueError) as caught:
            capacity.analyze(data)
        self.assertIn("cores_per_socket", str(caught.exception))

    def test_topology_is_optional(self):
        data = {"hosts": [{"id": "a", "vcpu": 48, "ram_mib": 1024,
                           "storage_gib": 10}],
                "vms": [{"id": "v", "host": "a", "vcpu": 1, "ram_mib": 1,
                         "storage_gib": 1}]}
        self.assertIn("capacity", capacity.analyze(data))


class Redundancy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((EX / "cluster-telco.json").read_text())

    def test_fixture_is_n_plus_one_feasible(self):
        result = capacity.analyze(self.data, 15, 6, 0)
        self.assertTrue(result["n_plus_one"])
        self.assertEqual(result["redundancy"], "N+1")

    def test_n_plus_two_is_evaluated_separately(self):
        result = capacity.analyze(self.data, 15, 6, 0, None, 2)
        self.assertIn("n_plus_two", result)
        self.assertTrue(result["n_plus_two"])

    def test_invalid_redundancy_rejected(self):
        with self.assertRaises(ValueError):
            capacity.analyze(self.data, 15, 6, 0, None, 3)

    def test_survives_uses_the_proposed_placement(self):
        hosts, vms = capacity.validate(self.data)
        cap = capacity.effective_capacity(hosts, 15, 6)
        demand = capacity.projected_demand(vms, 0)
        ok, failing = consolidation.survives(vms, cap, demand, set(), 1)
        self.assertTrue(ok)
        self.assertEqual(failing, [])

    def test_removing_everything_is_not_feasible(self):
        hosts, vms = capacity.validate(self.data)
        cap = capacity.effective_capacity(hosts, 15, 6)
        demand = capacity.projected_demand(vms, 0)
        ok, _ = consolidation.survives(
            vms, cap, demand, {h["id"] for h in hosts[:-1]}, 1)
        self.assertFalse(ok)


class Plan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((EX / "cluster-telco.json").read_text())
        cls.cores = consolidation.plan(cls.data, 15, 6, 0, POLICY, 1, "cores")
        cls.efficiency = consolidation.plan(cls.data, 15, 6, 0, POLICY, 1,
                                            "efficiency")
        cls.strict = consolidation.plan(cls.data, 15, 6, 0, POLICY, 2, "cores")

    def test_both_objectives_retire_something(self):
        self.assertTrue(self.cores["retired"])
        self.assertTrue(self.efficiency["retired"])

    def test_objectives_differ(self):
        self.assertNotEqual(self.cores["retired"], self.efficiency["retired"])

    def test_efficiency_removes_the_padding(self):
        self.assertEqual(
            self.efficiency["licence_after"]["minimum_padding_cores"], 0)
        self.assertGreater(
            self.cores["licence_after"]["minimum_padding_cores"], 0)

    def test_savings_are_consistent_with_the_licence_positions(self):
        for plan in (self.cores, self.efficiency):
            before = plan["licence_before"]["billable_cores"]
            after = plan["licence_after"]["billable_cores"]
            self.assertEqual(plan["cores_released"], before - after)
            self.assertAlmostEqual(
                plan["cost_avoided_per_term"],
                plan["licence_before"]["cost_per_term"]
                - plan["licence_after"]["cost_per_term"], places=2)

    def test_stricter_redundancy_costs_savings(self):
        self.assertLessEqual(self.strict["cores_released"],
                             self.cores["cores_released"])

    def test_every_step_preserves_redundancy_and_target(self):
        for plan in (self.cores, self.efficiency):
            for step in plan["steps"]:
                self.assertEqual(step["redundancy_verified"],
                                 plan["redundancy"])
                self.assertIsNot(step["ratio_after"]["within_target"], False)

    def test_retired_and_retained_partition_the_cluster(self):
        hosts = {host["id"] for host in self.data["hosts"]}
        for plan in (self.cores, self.efficiency, self.strict):
            self.assertEqual(set(plan["retired"]) | set(plan["retained"]),
                             hosts)
            self.assertEqual(set(plan["retired"]) & set(plan["retained"]),
                             set())

    def test_final_placement_covers_every_vm(self):
        placed = {entry["vm"] for entry in self.cores["final_placement"]}
        self.assertEqual(placed, {vm["id"] for vm in self.data["vms"]})
        retired = set(self.cores["retired"])
        for entry in self.cores["final_placement"]:
            self.assertNotIn(entry["host"], retired)

    def test_rejections_explain_the_retained_hosts(self):
        explained = {entry["host"] for entry in self.cores["rejections"]}
        self.assertTrue(set(self.cores["retained"]) & explained)

    def test_binding_constraint_names_a_dimension(self):
        binding = self.cores["binding_constraint"]
        self.assertIn(binding["tightest_dimension"], capacity.DIM)
        self.assertTrue(binding["explanation"])
        self.assertEqual(set(binding["per_dimension"]), set(capacity.DIM))

    def test_ratio_target_blocks_consolidation_when_tight(self):
        policy = dict(POLICY, target_vcpu_per_core=1)
        plan = consolidation.plan(self.data, 15, 6, 0, policy, 1, "cores")
        self.assertEqual(plan["retired"], [])
        self.assertTrue(any("ratio would reach" in entry["reason"]
                            for entry in plan["rejections"]))

    def test_unknown_objective_rejected(self):
        with self.assertRaises(ValueError):
            consolidation.plan(self.data, 15, 6, 0, POLICY, 1, "cheapest")

    def test_plan_is_deterministic(self):
        again = consolidation.plan(self.data, 15, 6, 0, POLICY, 1, "cores")
        self.assertEqual(again["retired"], self.cores["retired"])
        self.assertEqual(again["steps"], self.cores["steps"])

    def test_declared_limitations_include_the_greedy_caveat(self):
        self.assertTrue(any("lower bound" in item
                            for item in self.cores["limitations"]))


class Reports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((EX / "cluster-telco.json").read_text())
        cls.analysis = capacity.analyze(cls.data, 15, 6, 0, POLICY, 1)
        cls.plan = consolidation.plan(cls.data, 15, 6, 0, POLICY, 1,
                                      "efficiency")

    def test_markdown_states_assumptions_and_cost(self):
        text = report.markdown(self.analysis, self.plan)
        self.assertIn("## Licensing position", text)
        self.assertIn("## Consolidation plan", text)
        self.assertIn("## Assumptions and limitations", text)
        self.assertIn("verify the per-CPU minimum", text)
        self.assertIn("never an authorization to power off a host", text)

    def test_markdown_without_licensing_omits_the_section(self):
        bare = capacity.analyze(self.data, 15, 6, 0)
        text = report.markdown(bare)
        self.assertNotIn("## Licensing position", text)
        self.assertIn("## Capacity position", text)

    def test_markdown_reports_the_binding_constraint(self):
        text = report.markdown(self.analysis, self.plan)
        self.assertIn("What stops it going further", text)

    def test_host_csv_marks_every_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.csv"
            report.write_hosts_csv(path, self.analysis, self.plan)
            rows = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(rows), 1 + len(self.data["hosts"]))
            retired = set(self.plan["retired"])
            for row in rows[1:]:
                fields = row.split(",")
                self.assertEqual(fields[-1],
                                 "retire" if fields[0] in retired
                                 else "retain")

    def test_host_csv_is_injection_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.csv"
            report.write_hosts_csv(path, self.analysis, self.plan)
            for line in path.read_text(encoding="utf-8").splitlines()[1:]:
                self.assertFalse(line.startswith(("=", "+", "@")))


class Cli(unittest.TestCase):
    def _args(self, output, *extra):
        return ["examples/cluster-telco.json" if Path(
            "examples/cluster-telco.json").exists()
            else str(EX / "cluster-telco.json"),
            "--cpu-ratio", "6", "--licensing", str(EX / "licensing.json"),
            "--output", str(output), *extra]

    def test_reports_are_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            self.assertEqual(capacity.main(self._args(output, "--plan")), 0)
            for name in ("analysis.json", "report.md",
                         "consolidation-plan.json", "hosts.csv"):
                self.assertTrue((output / name).exists(), name)

    def test_reports_are_not_overwritten_silently(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            capacity.main(self._args(output))
            self.assertEqual(capacity.main(self._args(output)), 1)

    def test_overwrite_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "reports"
            capacity.main(self._args(output))
            self.assertEqual(capacity.main(self._args(output, "--overwrite")),
                             0)

    def test_invalid_licensing_policy_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"discount": 1}', encoding="utf-8")
            self.assertEqual(capacity.main([
                str(EX / "cluster-telco.json"), "--licensing", str(bad),
                "--output", str(Path(tmp) / "out")]), 1)

    def test_n_plus_two_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(capacity.main(self._args(
                Path(tmp) / "out", "--redundancy", "2", "--plan")), 0)


if __name__ == "__main__":
    unittest.main()
