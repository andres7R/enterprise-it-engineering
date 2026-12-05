import unittest
import tempfile
import json
import csv
from pathlib import Path
from migration_toolkit import assess,load,run

EX=Path(__file__).resolve().parents[1]/"examples"
class Tests(unittest.TestCase):
    def setUp(self):
        self.v=load(EX/"vms.csv",["vm_id","vcpus","ram_mib","storage_gib","source_network","ip"])
        self.f=load(EX/"flavors.csv",["name","vcpus","ram_mib"])
        self.n=load(EX/"networks.csv",["source_network","target_network","target_cidr"])
        self.q=json.loads((EX/"quotas.json").read_text())
    def report(self):
        return assess(self.v,self.f,self.n,self.q)
    def test_clean(self):
        r=self.report()
        self.assertEqual(r["summary"],{"total":3,"blocked":0})
        self.assertEqual(r["capacity"]["ram_mib"]["demand"],16384)
        self.assertEqual(r["capacity"]["storage_gib"]["remaining"],300)
        self.assertEqual(r["warnings"],[])
    def test_determinism(self):
        r=self.report()
        self.v.reverse()
        self.f.reverse()
        self.assertEqual(r,self.report())
    def test_duplicate_ip(self):
        self.v[2]["ip"]=self.v[0]["ip"]
        self.assertEqual(self.report()["summary"]["blocked"],2)
    def test_network_scope(self):
        self.n[1]["target_cidr"]="192.0.2.0/24"
        self.v[1]["ip"]=self.v[0]["ip"]
        self.assertEqual(self.report()["summary"]["blocked"],0)
    def test_missing_mapping(self):
        self.v[0]["source_network"]="missing"
        self.assertEqual(self.report()["summary"]["blocked"],1)
    def test_outside(self):
        self.v[0]["ip"]="203.0.113.1"
        self.assertEqual(self.report()["summary"]["blocked"],1)
    def test_reserved(self):
        self.v[0]["ip"]="192.0.2.255"
        self.assertEqual(self.report()["summary"]["blocked"],1)
    def test_no_flavor(self):
        self.v[0]["vcpus"]="99"
        self.assertIn("CAPACITY_LOWER_BOUND_NO_FLAVOR",self.report()["warnings"])
    def test_quota(self):
        self.q["vcpus"]=7
        self.assertIn("INSUFFICIENT_VCPUS",self.report()["warnings"])
    def test_invalid_number(self):
        self.v[0]["ram_mib"]="-1"
        with self.assertRaises(ValueError):
            self.report()
    def test_duplicate_id(self):
        self.v[1]["vm_id"]=self.v[0]["vm_id"]
        with self.assertRaises(ValueError):
            self.report()
    def test_bad_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"bad.csv"
            p.write_text("name,vcpus\nsmall\n")
            with self.assertRaises(ValueError):
                load(p,["name","vcpus"])
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            args=["--vms",str(EX/"vms.csv"),"--flavors",str(EX/"flavors.csv"),"--networks",str(EX/"networks.csv"),"--quotas",str(EX/"quotas.json"),"--output",tmp]
            self.assertEqual(run(args),0)
            self.assertEqual(json.loads((Path(tmp)/"assessment.json").read_text())["summary"]["total"],3)
            with (Path(tmp)/"assessment.csv").open() as s:
                self.assertEqual(len(list(csv.DictReader(s))),3)
            self.assertEqual(run(args),1)
