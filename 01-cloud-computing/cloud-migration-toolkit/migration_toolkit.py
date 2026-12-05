"""Offline migration assessment — Andrés Ramírez."""
import argparse
import csv
import ipaddress
import json
import sys
from pathlib import Path
from collections import Counter

def load(path, fields):
    with open(path, encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != fields:
            raise ValueError(f"{path}: invalid CSV header")
        rows = []
        for line, row in enumerate(reader, 2):
            if None in row or any(v is None or not v.strip() for v in row.values()):
                raise ValueError(f"{path}:{line}: invalid fields")
            rows.append({k: v.strip() for k, v in row.items()})
        if not rows:
            raise ValueError("empty inventory")
        return rows

def number(value, minimum=1):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError("expected integer")
    n = int(value)
    if n < minimum:
        raise ValueError("resource below minimum")
    return n

def unique(rows, key):
    if len({r[key] for r in rows}) != len(rows):
        raise ValueError(f"duplicate {key}")

def assess(vms, flavors, networks, quotas):
    unique(vms, "vm_id")
    unique(flavors, "name")
    unique(networks, "source_network")
    catalog = [(number(f["vcpus"]), number(f["ram_mib"]), f["name"]) for f in flavors]
    mapping, cidrs = {}, {}
    for n in networks:
        target = n["target_network"]
        cidr = ipaddress.ip_network(n["target_cidr"])
        if target in cidrs and cidrs[target] != cidr:
            raise ValueError("inconsistent target CIDR")
        cidrs[target] = cidr
        mapping[n["source_network"]] = (target, cidr)
    limits = {k: number(quotas[k], 0) for k in ("vcpus", "ram_mib", "storage_gib")}
    results, addresses = [], Counter()
    for vm in sorted(vms, key=lambda x: x["vm_id"]):
        cpu, ram, disk = (number(vm[k]) for k in ("vcpus","ram_mib","storage_gib"))
        ip = ipaddress.ip_address(vm["ip"])
        candidates = sorted(f for f in catalog if f[0] >= cpu and f[1] >= ram)
        flavor = candidates[0] if candidates else None
        issues = [] if flavor else ["NO_COMPATIBLE_FLAVOR"]
        target = mapping.get(vm["source_network"])
        if not target:
            issues.append("MISSING_NETWORK_MAPPING")
        else:
            network, cidr = target
            if ip not in cidr:
                issues.append("IP_OUTSIDE_TARGET_CIDR")
            elif cidr.version == 4 and cidr.prefixlen < 31 and ip in (cidr.network_address,cidr.broadcast_address):
                issues.append("RESERVED_NETWORK_ADDRESS")
            addresses[(network,str(ip))] += 1
        results.append(dict(vm_id=vm["vm_id"],target_network=target[0] if target else "",
                            ip=str(ip),flavor=flavor[2] if flavor else "",
                            vcpus=cpu,ram_mib=ram,storage_gib=disk,
                            allocated_vcpus=flavor[0] if flavor else None,
                            allocated_ram_mib=flavor[1] if flavor else None,issues=issues))
    for r in results:
        if r["target_network"] and addresses[(r["target_network"],r["ip"])] > 1:
            r["issues"].append("DUPLICATE_TARGET_IP")
        r["status"] = "blocked" if r["issues"] else "ready_for_review"
    demand = {"vcpus":sum(r["allocated_vcpus"] or r["vcpus"] for r in results),
              "ram_mib":sum(r["allocated_ram_mib"] or r["ram_mib"] for r in results),
              "storage_gib":sum(r["storage_gib"] for r in results)}
    capacity = {k:dict(demand=demand[k],quota=limits[k],remaining=limits[k]-demand[k]) for k in limits}
    warnings = ["INSUFFICIENT_"+k.upper() for k in limits if demand[k]>limits[k]]
    if any(not r["flavor"] for r in results):
        warnings.append("CAPACITY_LOWER_BOUND_NO_FLAVOR")
    return dict(version="0.1.0",capacity=capacity,warnings=warnings,
                summary=dict(total=len(results),blocked=sum(bool(r["issues"]) for r in results)),vms=results)

def run(args=None):
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("vms","flavors","networks","quotas","output"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args(args)
    try:
        r=assess(load(a.vms,["vm_id","vcpus","ram_mib","storage_gib","source_network","ip"]),
                 load(a.flavors,["name","vcpus","ram_mib"]),
                 load(a.networks,["source_network","target_network","target_cidr"]),
                 json.loads(a.quotas.read_text(encoding="utf-8")))
        a.output.mkdir(parents=True,exist_ok=True)
        jp,cp=a.output/"assessment.json",a.output/"assessment.csv"
        if jp.exists() or cp.exists():
            raise ValueError("reports already exist")
        with jp.open("x",encoding="utf-8") as s:
            json.dump(r,s,indent=2)
        with cp.open("x",encoding="utf-8",newline="") as s:
            w=csv.DictWriter(s,fieldnames=list(r["vms"][0]))
            w.writeheader()
            for row in r["vms"]:
                safe={k:";".join(v) if isinstance(v,list) else v for k,v in row.items()}
                for k,v in safe.items():
                    if isinstance(v,str) and v.startswith(("=","+","-","@","\t","\r","\n")):
                        safe[k]="'"+v
                w.writerow(safe)
        print(json.dumps(r["summary"]),r["warnings"])
        return 2 if r["summary"]["blocked"] or r["warnings"] else 0
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print(f"Assessment error: {exc}",file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(run())
