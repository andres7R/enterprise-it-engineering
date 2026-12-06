"""Offline cluster capacity and evacuation planner. Andrés Ramírez."""
import argparse
import json
import sys
from pathlib import Path

DIM=("vcpu","ram_mib","storage_gib")

def integer(x,minimum=0):
    if type(x) is not int or x<minimum:
        raise ValueError("expected integer >= "+str(minimum))
    return x

def validate(data):
    hosts, vms=data["hosts"],data["vms"]
    if not hosts or len(hosts)>100 or len(vms)>5000:
        raise ValueError("requires 1-100 hosts and at most 5000 VMs")
    ids=set()
    for h in hosts:
        if not isinstance(h["id"],str) or not h["id"].strip() or h["id"] in ids:
            raise ValueError("invalid or duplicate host id")
        ids.add(h["id"])
        for k in DIM: integer(h[k],1)
    seen=set()
    for vm in vms:
        if not isinstance(vm["id"],str) or not vm["id"].strip() or vm["id"] in seen:
            raise ValueError("invalid or duplicate VM id")
        seen.add(vm["id"])
        if vm["host"] not in ids: raise ValueError("unknown VM host")
        for k in DIM: integer(vm[k],1)
    return hosts,vms

def analyze(data, reserve_pct=15, cpu_ratio=2, growth_pct=0):
    integer(reserve_pct);integer(cpu_ratio,1);integer(growth_pct)
    if reserve_pct>=100 or cpu_ratio>16 or growth_pct>300:
        raise ValueError("policy outside supported bounds")
    hosts,vms=validate(data)
    capacity={h["id"]:{k:h[k]*(cpu_ratio if k=="vcpu" else 1)*(100-reserve_pct)//100 for k in DIM} for h in hosts}
    demand={v["id"]:{k:(v[k]*(100+growth_pct)+99)//100 for k in DIM} for v in vms}
    def scenario(removed):
        free={h:dict(c) for h,c in capacity.items() if h not in removed}
        placement={}; moved=[]; unplaced=[]
        # Preserve surviving placements; evacuate only removed hosts.
        for v in sorted(vms,key=lambda v:v["id"]):
            if v["host"] in free:
                placement[v["id"]]=v["host"]
                for k in DIM: free[v["host"]][k]-=demand[v["id"]][k]
        overloaded=sorted(h for h,c in free.items() if min(c.values())<0)
        evac=sorted((v for v in vms if v["host"] in removed),
                    key=lambda v:(-demand[v["id"]]["ram_mib"],-demand[v["id"]]["vcpu"],-demand[v["id"]]["storage_gib"],v["id"]))
        for v in evac:
            d=demand[v["id"]]
            fits=[h for h,c in free.items() if all(c[k]>=d[k] for k in DIM)]
            if not fits:
                unplaced.append(v["id"]);continue
            h=min(fits,key=lambda h:(free[h]["ram_mib"]-d["ram_mib"],free[h]["vcpu"]-d["vcpu"],h))
            placement[v["id"]]=h
            moved.append({"vm":v["id"],"from":v["host"],"to":h})
            for k in DIM: free[h][k]-=d[k]
        return {"removed":sorted(removed),"feasible":not overloaded and not unplaced,
                "overloaded":overloaded,"unplaced":unplaced,"moves":moved,"remaining":free}
    baseline=scenario(set())
    failures=[scenario({h["id"]}) for h in sorted(hosts,key=lambda h:h["id"])]
    # Consolidation candidate must survive the removal AND any further host loss.
    candidates=[]
    for h in sorted(capacity):
        first=scenario({h})
        if not first["feasible"] or len(hosts)<3: continue
        # Re-run failover from the actual proposed placement, not the old inventory.
        # Keep surviving placements fixed; greedy evacuations are conservative.
        moved={m["vm"]:m["to"] for m in first["moves"]}
        updated=[dict(v,host=moved.get(v["id"],v["host"])) for v in vms]
        # Explicitly evaluate each additional failure against proposed placement.
        remaining_hosts=[x for x in hosts if x["id"]!=h]
        ok=True
        for lost in remaining_hosts:
            free={x["id"]:dict(capacity[x["id"]]) for x in remaining_hosts if x["id"]!=lost["id"]}
            for v in updated:
                if v["host"] in free:
                    for k in DIM: free[v["host"]][k]-=demand[v["id"]][k]
            if any(min(c.values())<0 for c in free.values()): ok=False;break
            for v in sorted((v for v in updated if v["host"]==lost["id"]),key=lambda v:(-demand[v["id"]]["ram_mib"],-demand[v["id"]]["vcpu"],v["id"])):
                d=demand[v["id"]]
                fits=[x for x,c in free.items() if all(c[k]>=d[k] for k in DIM)]
                if not fits: ok=False;break
                dest=min(fits,key=lambda x:(free[x]["ram_mib"]-d["ram_mib"],free[x]["vcpu"]-d["vcpu"],x))
                for k in DIM: free[dest][k]-=d[k]
            if not ok: break
        if ok: candidates.append(first)
    total={k:sum(c[k] for c in capacity.values()) for k in DIM}
    used={k:sum(d[k] for d in demand.values()) for k in DIM}
    return {"policy":{"reserve_pct":reserve_pct,"cpu_ratio":cpu_ratio,"growth_pct":growth_pct},
            "capacity":total,"demand":used,"baseline":baseline,"n_plus_one":baseline["feasible"] and all(s["feasible"] for s in failures),
            "failure_scenarios":failures,"consolidation_candidates":candidates,
            "limitations":["Static allocated resources, not observed utilization","Greedy placement is not an optimal solver","Local storage model; no shared datastore, affinity, licensing or live migration validation","Review required before any infrastructure change"]}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory",type=Path)
    p.add_argument("--reserve",type=int,default=15)
    p.add_argument("--cpu-ratio",type=int,default=2)
    p.add_argument("--growth",type=int,default=0)
    a=p.parse_args(argv)
    try:
        if a.inventory.stat().st_size>2_000_000: raise ValueError("inventory exceeds 2 MB")
        result=analyze(json.loads(a.inventory.read_text(encoding="utf-8")),a.reserve,a.cpu_ratio,a.growth)
        print(json.dumps(result,indent=2))
        return 0 if result["n_plus_one"] else 2
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print("Invalid inventory: "+str(exc),file=sys.stderr);return 1
if __name__=="__main__":
    sys.exit(main())
