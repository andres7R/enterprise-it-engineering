import unittest
import json
from pathlib import Path
from capacity import analyze

class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.data=json.loads((Path(__file__).resolve().parents[1]/"examples/cluster.json").read_text())
    def test_demo(self):
        r=analyze(self.data)
        self.assertTrue(r["n_plus_one"])
        self.assertEqual(len(r["consolidation_candidates"]),4)
        self.assertEqual(r["demand"]["vcpu"],20)
    def test_growth(self):
        self.assertEqual(analyze(self.data,growth_pct=50)["demand"]["vcpu"],30)
    def test_overload(self):
        self.data["vms"][0]["ram_mib"]=999999
        self.assertFalse(analyze(self.data)["n_plus_one"])
    def test_duplicate(self):
        self.data["hosts"].append(self.data["hosts"][0])
        with self.assertRaises(ValueError): analyze(self.data)
    def test_unknown(self):
        self.data["vms"][0]["host"]="missing"
        with self.assertRaises(ValueError): analyze(self.data)
    def test_reserve(self):
        with self.assertRaises(ValueError): analyze(self.data,reserve_pct=100)
    def test_single_host(self):
        self.data["hosts"]=self.data["hosts"][:1]
        self.data["vms"]=self.data["vms"][:1]
        self.assertFalse(analyze(self.data)["n_plus_one"])
    def test_no_consolidation_two_hosts(self):
        self.data["hosts"]=self.data["hosts"][:2]
        self.data["vms"]=self.data["vms"][:2]
        self.assertEqual(analyze(self.data)["consolidation_candidates"],[])
    def test_deterministic(self):
        r=analyze(self.data)
        self.data["hosts"].reverse();self.data["vms"].reverse()
        self.assertEqual(r,analyze(self.data))
    def test_evacuation_conserves_resources(self):
        r=analyze(self.data)
        for s in r["failure_scenarios"]:
            self.assertEqual(len(s["moves"]),1)
            self.assertEqual(sum(c["vcpu"] for c in s["remaining"].values()),3*27-20)
