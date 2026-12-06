"""Multi-host consolidation planning under redundancy and ratio constraints.

The base engine answers "can one host be removed". The question a licensing
programme actually asks is "how many, which ones, and what does the cluster
look like afterwards" — and the answer has to hold three constraints at once:

1. **Redundancy.** After the removals, the cluster must still survive the loss
   of one host (N+1) or any two hosts (N+2), evaluated from the *proposed*
   placement rather than the original inventory. Checking against the old
   placement is the mistake that makes a consolidation plan look safe.
2. **Ratio.** Fewer physical cores carrying the same allocated vCPU raises the
   vCPU-per-core ratio. A target ratio is a planning assumption about
   contention, so a plan that breaches it is reported as breaching it instead
   of being quietly accepted.
3. **Licensing.** Savings come from licensed cores, not from capacity. Hosts
   whose sockets are padded up to the contractual minimum release more licence
   than their capacity contribution suggests, so they are retired first.

The search is greedy: each step takes the host whose removal releases the most
licensed cores while all constraints still hold, then re-plans. Greedy is a
lower bound, not an optimum — a different order can sometimes retire one host
more. The report says so rather than presenting the result as the maximum.
"""
from __future__ import annotations

from itertools import combinations

import licensing
from capacity import DIM, effective_capacity, projected_demand, simulate

MAX_PAIR_HOSTS = 60
OBJECTIVES = ("cores", "efficiency")


def rehome(vms, scenario):
    """Apply a scenario's moves, so the next check starts where this ended."""
    moved = {move["vm"]: move["to"] for move in scenario["moves"]}
    return [dict(vm, host=moved.get(vm["id"], vm["host"])) for vm in vms]


def survives(vms, capacity, demand, removed, redundancy):
    """Does the cluster survive further host losses after these removals?

    Returns (ok, first_failing_set). The placement after `removed` is adopted
    before testing, because that is the state the cluster would actually be in.
    """
    base = simulate(vms, capacity, demand, removed)
    if not base["feasible"]:
        return False, sorted(removed)
    placed = rehome(vms, base)
    survivors = sorted(host for host in capacity if host not in set(removed))
    if redundancy >= 2 and len(survivors) > MAX_PAIR_HOSTS:
        raise ValueError(
            f"N+2 evaluation is capped at {MAX_PAIR_HOSTS} surviving hosts; "
            f"this cluster has {len(survivors)}")
    losses = [(host,) for host in survivors]
    if redundancy >= 2:
        losses += list(combinations(survivors, 2))
    for loss in losses:
        further = set(removed) | set(loss)
        if len(further) >= len(capacity):
            return False, sorted(further)
        if not simulate(placed, capacity, demand, further)["feasible"]:
            return False, sorted(further)
    return True, []


def binding_constraint(hosts, vms, capacity, demand, removed, policy):
    """Which dimension stops the cluster consolidating further.

    "You cannot retire another host" is not an answer anyone can act on. The
    useful answer names the dimension: buying memory, buying cores and buying
    disk are three different purchase orders, and the ratio target is not a
    purchase at all.
    """
    # capacity is keyed by host identifier, not a list of host objects.
    retained = [host for host in capacity if host not in set(removed)]
    worst = {}
    for lost in retained:
        scenario = simulate(vms, capacity, demand, set(removed) | {lost})
        for host, left in scenario["remaining"].items():
            for dimension in DIM:
                total = capacity[host][dimension] or 1
                slack = left[dimension] / total
                if dimension not in worst or slack < worst[dimension]["slack"]:
                    worst[dimension] = {"slack": round(slack, 4),
                                        "host": host, "on_loss_of": lost}
    tightest = min(worst, key=lambda key: worst[key]["slack"]) if worst else ""
    target = policy["target_vcpu_per_core"]
    current = licensing.ratio(hosts, vms, policy, removed)
    ratio_binding = bool(target and current["vcpu_per_core"] is not None
                         and current["vcpu_per_core"] >= target)
    return {
        "per_dimension": worst,
        "tightest_dimension": tightest,
        "ratio_is_binding": ratio_binding,
        "explanation": (
            f"The vCPU-per-core target of {target} is reached, so capacity is "
            f"no longer the constraint: the ratio is."
            if ratio_binding else
            f"{tightest} is the tightest dimension in the worst single-host "
            f"failure, with "
            f"{worst[tightest]['slack'] * 100:.1f}% of "
            f"{worst[tightest]['host']} left when "
            f"{worst[tightest]['on_loss_of']} is lost."
            if tightest else "No surviving host remains to evaluate."),
    }


def plan(data, reserve_pct=15, cpu_ratio=2, growth_pct=0,
         licensing_policy=None, redundancy=1, objective="cores"):
    """Greedy consolidation sequence with the licensing effect of each step.

    Two objectives, because they are different decisions and the tool should
    not pick one on the operator's behalf:

    * `cores` releases the most licensed cores per step. It retires the
      largest hosts first, which maximises cores released and tends to retain
      the hosts whose sockets are padded up to the contractual minimum.
    * `efficiency` retires the least licence-efficient hosts first — those
      paying for the most cores they cannot use. It releases fewer cores but
      removes the waste, and leaves a fleet whose licensing matches its
      capacity.
    """
    if objective not in OBJECTIVES:
        raise ValueError(f"objective must be one of {OBJECTIVES}")
    from capacity import validate

    hosts, vms = validate(data)
    policy = licensing.load_policy(licensing_policy)
    capacity = effective_capacity(hosts, reserve_pct, cpu_ratio)
    demand = projected_demand(vms, growth_pct)
    target = policy["target_vcpu_per_core"]

    removed, steps, rejected = [], [], []
    current_vms = list(vms)
    while True:
        best = None
        for host in sorted(host["id"] for host in hosts):
            if host in removed:
                continue
            attempt = removed + [host]
            if len(attempt) >= len(hosts):
                rejected.append({"host": host,
                                 "reason": "would leave no surviving host"})
                continue
            ok, failing = survives(vms, capacity, demand, set(attempt),
                                   redundancy)
            if not ok:
                rejected.append({
                    "host": host,
                    "reason": f"cluster would not survive the loss of "
                              f"{', '.join(failing)} afterwards",
                    "redundancy": f"N+{redundancy}"})
                continue
            after_ratio = licensing.ratio(hosts, vms, policy, attempt)
            if target and after_ratio["vcpu_per_core"] is not None \
                    and after_ratio["vcpu_per_core"] > target:
                rejected.append({
                    "host": host,
                    "reason": f"ratio would reach "
                              f"{after_ratio['vcpu_per_core']} vCPU per core, "
                              f"above the {target} target"})
                continue
            saving = licensing.savings(hosts, vms, policy, attempt)
            previous = (licensing.savings(hosts, vms, policy, removed)
                        if removed else None)
            released = saving["cores_released"] - (
                previous["cores_released"] if previous else 0)
            entry = licensing.host_licence(
                next(h for h in hosts if h["id"] == host), policy)
            # Padding share: the fraction of this host's licence that buys
            # cores it does not have. 0.5 means half the bill is the minimum.
            padding = (entry["minimum_padding"] / entry["licensed_cores"]
                       if entry["licensed_cores"] else 0)
            if objective == "cores":
                key = (-released, -padding, after_ratio["vcpu_per_core"] or 0,
                       host)
            else:
                key = (-padding, -released, after_ratio["vcpu_per_core"] or 0,
                       host)
            if best is None or key < best["key"]:
                best = {"key": key, "host": host, "saving": saving,
                        "ratio": after_ratio, "released_this_step": released}
        if best is None:
            break
        removed.append(best["host"])
        scenario = simulate(vms, capacity, demand, set(removed))
        steps.append({
            "step": len(steps) + 1,
            "retire": best["host"],
            "retired_so_far": sorted(removed),
            "cores_released_this_step": best["released_this_step"],
            "cumulative": best["saving"],
            "ratio_after": {key: best["ratio"][key] for key in
                            ("physical_cores", "allocated_vcpu",
                             "vcpu_per_core", "target_vcpu_per_core",
                             "within_target")},
            "moves": scenario["moves"],
            "redundancy_verified": f"N+{redundancy}",
        })
        current_vms = rehome(vms, scenario)

    binding = binding_constraint(hosts, vms, capacity, demand, removed, policy)
    final = licensing.cluster_licence(hosts, policy, removed)
    baseline = licensing.cluster_licence(hosts, policy)
    return {
        "redundancy": f"N+{redundancy}",
        "policy": {"reserve_pct": reserve_pct, "cpu_ratio": cpu_ratio,
                   "growth_pct": growth_pct,
                   "target_vcpu_per_core": target or None},
        "steps": steps,
        "retired": sorted(removed),
        "retained": sorted(host["id"] for host in hosts
                           if host["id"] not in removed),
        "licence_before": baseline,
        "licence_after": final,
        "cores_released": baseline["billable_cores"] - final["billable_cores"],
        "cost_avoided_per_term": round(baseline["cost_per_term"]
                                       - final["cost_per_term"], 2),
        "term": policy["term"],
        "currency": policy["currency"],
        "final_ratio": licensing.ratio(hosts, vms, policy, removed),
        "final_placement": [{"vm": vm["id"], "host": vm["host"]}
                            for vm in sorted(current_vms,
                                             key=lambda v: v["id"])],
        "binding_constraint": binding,
        "rejections": rejected,
        "objective": objective,
        "method": ("greedy under the chosen objective: "
                   + ("the host releasing the most licensed cores"
                      if objective == "cores"
                      else "the least licence-efficient host, meaning the one "
                           "paying for the most cores it does not have")
                   + " is retired at each step, provided redundancy and the "
                     "ratio target still hold when evaluated from the "
                     "proposed placement"),
        "limitations": [
            "Greedy ordering is a lower bound. A different retirement order "
            "can occasionally retire one more host, so treat the count as "
            "achievable rather than maximal.",
            "Allocated resources, not observed utilization. A cluster sized "
            "on allocation is sized for what was requested, which is usually "
            "more than what is used.",
            "Local storage model: no shared datastore, affinity or "
            "anti-affinity rules, NUMA, network or live migration validation.",
            "Licensing figures depend entirely on the supplied policy. "
            "Verify the per-CPU minimum, any order minimum and the price "
            "against the current agreement.",
            "A plan is an input to a change process, never an authorization "
            "to power off a host.",
        ],
    }
