"""Deterministic dependency-aware migration wave planner."""
from collections import defaultdict

def plan(report, dependencies, max_vms=2, max_vcpus=8, max_storage_gib=200):
    if min(max_vms,max_vcpus,max_storage_gib)<1:
        raise ValueError("wave limits must be positive")
    rows={r["vm_id"]:r for r in report["vms"]}
    deps=defaultdict(set)
    for edge in dependencies:
        vm, parent=edge["vm_id"],edge["depends_on"]
        if vm not in rows or parent not in rows:
            raise ValueError("dependency references unknown VM")
        if vm==parent:
            raise ValueError("self dependency")
        deps[vm].add(parent)
    pending=set(rows)
    completed=set()
    excluded={}
    for vm,r in rows.items():
        if r["status"]=="blocked":
            excluded[vm]="ASSESSMENT_BLOCKED"
        elif r["allocated_vcpus"]>max_vcpus or r["storage_gib"]>max_storage_gib:
            excluded[vm]="EXCEEDS_WAVE_LIMIT"
    pending-=excluded.keys()
    waves=[]
    while pending:
        # Propagate excluded dependencies before selecting a wave.
        changed=True
        while changed:
            changed=False
            for vm in sorted(pending):
                if deps[vm] & excluded.keys():
                    excluded[vm]="DEPENDENCY_BLOCKED"
                    pending.remove(vm)
                    changed=True
        if not pending:
            break
        eligible=sorted(vm for vm in pending if deps[vm]<=completed)
        if not eligible:
            for vm in sorted(pending):
                excluded[vm]="CYCLE_OR_DEPENDS_ON_CYCLE"
            break
        selected=[]; cpu=0; disk=0
        for vm in eligible:
            r=rows[vm]
            if len(selected)<max_vms and cpu+r["allocated_vcpus"]<=max_vcpus and disk+r["storage_gib"]<=max_storage_gib:
                selected.append(vm)
                cpu+=r["allocated_vcpus"]
                disk+=r["storage_gib"]
        waves.append(dict(wave=len(waves)+1,vm_ids=selected,vcpus=cpu,storage_gib=disk))
        completed.update(selected)
        pending.difference_update(selected)
    return dict(waves=waves,excluded=excluded,global_warnings=report["warnings"],
                review_required=True)
