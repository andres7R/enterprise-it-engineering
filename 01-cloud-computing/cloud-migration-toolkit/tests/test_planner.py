import unittest
from planner import plan

def row(name,status="ready_for_review",cpu=2,disk=20):
    return dict(vm_id=name,status=status,allocated_vcpus=cpu,storage_gib=disk)
def report(*rows):
    return dict(vms=list(rows),warnings=[])
def edge(a,b):
    return dict(vm_id=a,depends_on=b)

class PlannerTests(unittest.TestCase):
    def test_chain(self):
        p=plan(report(row("a"),row("b"),row("c")),[edge("a","b"),edge("b","c")])
        self.assertEqual([w["vm_ids"] for w in p["waves"]],[["c"],["b"],["a"]])
    def test_limits(self):
        p=plan(report(row("a"),row("b"),row("c")),[],max_vcpus=2)
        self.assertEqual(len(p["waves"]),3)
    def test_cycle(self):
        p=plan(report(row("a"),row("b")),[edge("a","b"),edge("b","a")])
        self.assertEqual(len(p["excluded"]),2)
    def test_blocked_dependency(self):
        p=plan(report(row("a"),row("b","blocked")),[edge("a","b")])
        self.assertEqual(p["excluded"]["a"],"DEPENDENCY_BLOCKED")
    def test_oversized(self):
        p=plan(report(row("a",cpu=99)),[])
        self.assertEqual(p["excluded"]["a"],"EXCEEDS_WAVE_LIMIT")
    def test_unknown(self):
        with self.assertRaises(ValueError):
            plan(report(row("a")),[edge("a","b")])
    def test_self(self):
        with self.assertRaises(ValueError):
            plan(report(row("a")),[edge("a","a")])
    def test_global_warning(self):
        r=report(row("a"));r["warnings"]=["INSUFFICIENT_VCPUS"]
        self.assertEqual(plan(r,[])["global_warnings"],r["warnings"])
