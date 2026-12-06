"""Offline cluster capacity, licensing and evacuation planner.

Three questions, answered from one static inventory and no hypervisor
connection: does the cluster survive a host loss, how many cores is it paying
to license, and which hosts could be retired without breaking either.
"""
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
        # CPU topology is optional, because the original model only needed a
        # physical core count. When it is present it must agree with that
        # count: a mismatch is an inventory error, and licensing is billed on
        # the topology rather than on the core total.
        if "sockets" in h or "cores_per_socket" in h:
            integer(h.get("sockets"),1);integer(h.get("cores_per_socket"),1)
            if h["sockets"]*h["cores_per_socket"]!=h["vcpu"]:
                raise ValueError(
                    "host "+h["id"]+": sockets x cores_per_socket must equal "
                    "vcpu (physical cores)")
    seen=set()
    for vm in vms:
        if not isinstance(vm["id"],str) or not vm["id"].strip() or vm["id"] in seen:
            raise ValueError("invalid or duplicate VM id")
        seen.add(vm["id"])
        if vm["host"] not in ids: raise ValueError("unknown VM host")
        for k in DIM: integer(vm[k],1)
    return hosts,vms

def effective_capacity(hosts, reserve_pct, cpu_ratio):
    """Usable capacity per host after the CPU ratio and the reserve."""
    return {h["id"]:{k:h[k]*(cpu_ratio if k=="vcpu" else 1)*(100-reserve_pct)//100
                     for k in DIM} for h in hosts}


def projected_demand(vms, growth_pct):
    """Allocated resources per VM with growth applied, rounded upward."""
    return {v["id"]:{k:(v[k]*(100+growth_pct)+99)//100 for k in DIM}
            for v in vms}


def simulate(vms, capacity, demand, removed):
    """Place every VM with the named hosts removed.

    Surviving placements are preserved and only the removed hosts are
    evacuated, which is what a maintenance or failure event actually does: a
    planner that reshuffles the whole cluster would report a feasibility the
    operator cannot reproduce. Evacuation is best fit on RAM then CPU, a
    conservative heuristic rather than an optimal solver.
    """
    free={h:dict(c) for h,c in capacity.items() if h not in removed}
    placement={}; moved=[]; unplaced=[]
    for v in sorted(vms,key=lambda v:v["id"]):
        if v["host"] in free:
            placement[v["id"]]=v["host"]
            for k in DIM: free[v["host"]][k]-=demand[v["id"]][k]
    overloaded=sorted(h for h,c in free.items() if min(c.values())<0)
    evac=sorted((v for v in vms if v["host"] in removed),
                key=lambda v:(-demand[v["id"]]["ram_mib"],
                              -demand[v["id"]]["vcpu"],
                              -demand[v["id"]]["storage_gib"],v["id"]))
    for v in evac:
        d=demand[v["id"]]
        fits=[h for h,c in free.items() if all(c[k]>=d[k] for k in DIM)]
        if not fits:
            unplaced.append(v["id"]);continue
        h=min(fits,key=lambda h:(free[h]["ram_mib"]-d["ram_mib"],
                                 free[h]["vcpu"]-d["vcpu"],h))
        placement[v["id"]]=h
        moved.append({"vm":v["id"],"from":v["host"],"to":h})
        for k in DIM: free[h][k]-=d[k]
    return {"removed":sorted(removed),
            "feasible":not overloaded and not unplaced,
            "overloaded":overloaded,"unplaced":unplaced,"moves":moved,
            "remaining":free}


def analyze(data, reserve_pct=15, cpu_ratio=2, growth_pct=0,
            licensing_policy=None, redundancy=1):
    integer(reserve_pct);integer(cpu_ratio,1);integer(growth_pct)
    if reserve_pct>=100 or cpu_ratio>16 or growth_pct>300:
        raise ValueError("policy outside supported bounds")
    hosts,vms=validate(data)
    capacity=effective_capacity(hosts,reserve_pct,cpu_ratio)
    demand=projected_demand(vms,growth_pct)
    def scenario(removed):
        return simulate(vms,capacity,demand,removed)

    if redundancy not in (1,2):
        raise ValueError("redundancy must be 1 (N+1) or 2 (N+2)")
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
    result={"policy":{"reserve_pct":reserve_pct,"cpu_ratio":cpu_ratio,"growth_pct":growth_pct},
            "redundancy":"N+"+str(redundancy),
            "capacity":total,"demand":used,"baseline":baseline,"n_plus_one":baseline["feasible"] and all(s["feasible"] for s in failures),
            "failure_scenarios":failures,"consolidation_candidates":candidates,
            "limitations":["Static allocated resources, not observed utilization","Greedy placement is not an optimal solver","Local storage model; no shared datastore, affinity, NUMA or live migration validation","Review required before any infrastructure change"]}
    if redundancy==2:
        # N+2 asks whether any two hosts can be lost together, evaluated from
        # the placement each first loss produces rather than from the original
        # inventory.
        from consolidation import survives
        ok,failing=survives(vms,capacity,demand,set(),2)
        result["n_plus_two"]=ok
        result["first_double_failure_not_absorbed"]=failing or None
    if licensing_policy is not None:
        import licensing as licensing_module
        result["licensing"]=licensing_module.summarize(
            hosts,vms,licensing_module.load_policy(licensing_policy))
    return result

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("inventory",type=Path)
    p.add_argument("--reserve",type=int,default=15,
                   help="percentage of each host held back for failover and "
                        "overhead")
    p.add_argument("--cpu-ratio",type=int,default=2,
                   help="planned virtual CPUs per physical core; an "
                        "assumption about contention, not a guarantee")
    p.add_argument("--growth",type=int,default=0,
                   help="percentage growth applied to every VM, rounded up")
    p.add_argument("--redundancy",type=int,default=1,choices=(1,2),
                   help="1 for N+1, 2 for N+2")
    p.add_argument("--licensing",type=Path,
                   help="per-core licensing policy JSON; without it no "
                        "licensing figures are produced")
    p.add_argument("--plan",action="store_true",
                   help="compute a multi-host consolidation sequence")
    p.add_argument("--objective",default="cores",choices=("cores","efficiency"),
                   help="cores releases the most licensed cores; efficiency "
                        "retires the least licence-efficient hosts first")
    p.add_argument("--output",type=Path,
                   help="directory for the written report, host table and "
                        "plan")
    p.add_argument("--overwrite",action="store_true")
    a=p.parse_args(argv)
    try:
        if a.inventory.stat().st_size>2_000_000: raise ValueError("inventory exceeds 2 MB")
        data=json.loads(a.inventory.read_text(encoding="utf-8"))
        policy=None
        if a.licensing:
            if a.licensing.stat().st_size>200_000: raise ValueError("licensing policy exceeds 200 KB")
            policy=json.loads(a.licensing.read_text(encoding="utf-8"))
        result=analyze(data,a.reserve,a.cpu_ratio,a.growth,policy,a.redundancy)
        plan=None
        if a.plan:
            import consolidation
            plan=consolidation.plan(data,a.reserve,a.cpu_ratio,a.growth,policy,
                                    a.redundancy,a.objective)
        if a.output:
            import report
            a.output.mkdir(parents=True,exist_ok=True)
            artifacts={"analysis.json":json.dumps(result,indent=2)+"\n",
                       "report.md":report.markdown(result,plan)}
            if plan is not None:
                artifacts["consolidation-plan.json"]=json.dumps(plan,indent=2)+"\n"
            for name,content in artifacts.items():
                target=a.output/name
                if target.exists() and not a.overwrite:
                    raise ValueError(str(target)+": report already exists; pass --overwrite")
                target.write_text(content,encoding="utf-8")
            if policy is not None:
                csv_path=a.output/"hosts.csv"
                if csv_path.exists():
                    if not a.overwrite: raise ValueError(str(csv_path)+": report already exists")
                    csv_path.unlink()
                report.write_hosts_csv(csv_path,result,plan)
            summary={"n_plus_one":result["n_plus_one"],"output":str(a.output)}
            if "n_plus_two" in result: summary["n_plus_two"]=result["n_plus_two"]
            if plan is not None:
                summary.update(retired=plan["retired"],
                               cores_released=plan["cores_released"],
                               cost_avoided_per_term=plan["cost_avoided_per_term"])
            print(json.dumps(summary))
        else:
            print(json.dumps({"analysis":result,"consolidation_plan":plan}
                             if plan is not None else result,indent=2))
        return 0 if result["n_plus_one"] else 2
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print("Invalid inventory: "+str(exc),file=sys.stderr);return 1
if __name__=="__main__":
    sys.exit(main())
