"""Per-core licensing and vCPU-to-core ratio analysis.

Capacity planning answers whether a cluster survives a host loss. It does not
answer the question that funds the work: how many cores are being licensed,
and how many fewer would be licensed if the cluster were consolidated.

Per-core licensing makes those two questions inseparable. Cores are licensed
per physical CPU with a contractual minimum per socket, so a half-populated
socket is billed as if it were full, and removing a host removes its whole
socket count rather than the fraction of capacity it was contributing.

**Commercial terms are inputs, not constants.** The per-socket minimum, the
order minimum and the price are policy values supplied by the operator and
read from a file. The defaults below are a common shape, not a quotation:
verify every figure against the current agreement before anyone budgets from
the output. The report repeats that warning, because a licensing number that
travels without its assumptions becomes a commitment.
"""
from __future__ import annotations

DEFAULT_POLICY = {
    "min_cores_per_cpu": 16,
    "minimum_order_cores": 0,
    "cost_per_core_term": 0.0,
    "term": "year",
    "currency": "USD",
    "target_vcpu_per_core": 0,
    "product": "unspecified",
}
INTEGER_FIELDS = ("min_cores_per_cpu", "minimum_order_cores",
                  "target_vcpu_per_core")


class LicensingError(ValueError):
    """Raised when a licensing policy or an inventory topology is unusable."""


def load_policy(raw):
    """Validate a licensing policy and fill the documented defaults."""
    if raw is None:
        return dict(DEFAULT_POLICY)
    if not isinstance(raw, dict):
        raise LicensingError("licensing policy must be an object")
    unknown = set(raw) - set(DEFAULT_POLICY) - {"_comment", "notes", "source"}
    if unknown:
        raise LicensingError("unknown licensing keys: "
                             + ", ".join(sorted(unknown)))
    policy = dict(DEFAULT_POLICY)
    policy.update({key: value for key, value in raw.items()
                   if key in DEFAULT_POLICY})
    for field in INTEGER_FIELDS:
        value = policy[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise LicensingError(f"{field} must be a non-negative integer")
    if policy["min_cores_per_cpu"] < 1:
        raise LicensingError("min_cores_per_cpu must be at least 1")
    cost = policy["cost_per_core_term"]
    if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
        raise LicensingError("cost_per_core_term must be a non-negative number")
    policy["cost_per_core_term"] = float(cost)
    for field in ("term", "currency", "product"):
        if not isinstance(policy[field], str) or not policy[field].strip():
            raise LicensingError(f"{field} must be a non-empty string")
    policy["notes"] = raw.get("notes", "")
    policy["source"] = raw.get("source", "")
    return policy


def topology(host):
    """Return (sockets, cores_per_socket) for a host, or None when absent."""
    if "sockets" in host and "cores_per_socket" in host:
        return host["sockets"], host["cores_per_socket"]
    return None


def host_licence(host, policy):
    """Licensed cores for one host.

    Each socket is billed at the greater of its populated cores and the
    contractual per-CPU minimum. A host with two eight-core CPUs under a
    sixteen-core minimum is licensed for thirty-two cores, not sixteen, which
    is why low-core-count hosts are the expensive ones to keep.
    """
    shape = topology(host)
    if shape is None:
        # Without topology the only honest assumption is one socket holding
        # every core, which understates licensing on multi-socket hardware.
        # The caller is told, rather than the difference being hidden.
        sockets, cores_per_socket, assumed = 1, host["vcpu"], True
    else:
        sockets, cores_per_socket, assumed = shape[0], shape[1], False
    billed_per_socket = max(cores_per_socket, policy["min_cores_per_cpu"])
    licensed = sockets * billed_per_socket
    return {
        "host": host["id"],
        "sockets": sockets,
        "cores_per_socket": cores_per_socket,
        "physical_cores": sockets * cores_per_socket,
        "licensed_cores": licensed,
        "minimum_padding": licensed - sockets * cores_per_socket,
        "topology_assumed": assumed,
    }


def cluster_licence(hosts, policy, removed=()):
    """Licensed cores and cost for a cluster, optionally with hosts removed."""
    removed = set(removed)
    retained = [host for host in hosts if host["id"] not in removed]
    per_host = [host_licence(host, policy) for host in retained]
    licensed = sum(entry["licensed_cores"] for entry in per_host)
    billable = max(licensed, policy["minimum_order_cores"])
    return {
        "hosts": len(per_host),
        "physical_cores": sum(entry["physical_cores"] for entry in per_host),
        "licensed_cores": licensed,
        "billable_cores": billable,
        "order_minimum_applied": billable > licensed,
        "minimum_padding_cores": sum(entry["minimum_padding"]
                                     for entry in per_host),
        "cost_per_term": round(billable * policy["cost_per_core_term"], 2),
        "term": policy["term"],
        "currency": policy["currency"],
        "per_host": per_host,
        "topology_assumed_for": sorted(entry["host"] for entry in per_host
                                       if entry["topology_assumed"]),
    }


def ratio(hosts, vms, policy, removed=()):
    """Allocated vCPU per physical core, per host and cluster-wide.

    This is the consolidation constraint that licensing pressure fights
    against: fewer licensed cores carrying the same allocated vCPU raises the
    ratio, and the ratio is a planning assumption about contention, not a
    performance guarantee.
    """
    removed = set(removed)
    retained = [host for host in hosts if host["id"] not in removed]
    cores = {host["id"]: host["vcpu"] for host in retained}
    allocated = {host["id"]: 0 for host in retained}
    unassigned = 0
    for vm in vms:
        if vm["host"] in allocated:
            allocated[vm["host"]] += vm["vcpu"]
        else:
            unassigned += vm["vcpu"]
    total_cores = sum(cores.values())
    total_allocated = sum(allocated.values()) + unassigned
    target = policy["target_vcpu_per_core"]
    cluster = round(total_allocated / total_cores, 2) if total_cores else None
    headroom = None
    if target and total_cores:
        # Cores that could be released before the target ratio is breached.
        headroom = total_cores - -(-total_allocated // target)
    return {
        "physical_cores": total_cores,
        "allocated_vcpu": total_allocated,
        "vcpu_per_core": cluster,
        "target_vcpu_per_core": target or None,
        "within_target": None if not target else (cluster is not None
                                                  and cluster <= target),
        "releasable_cores_at_target": headroom,
        "per_host": [{"host": host, "physical_cores": cores[host],
                      "allocated_vcpu": allocated[host],
                      "vcpu_per_core": round(allocated[host] / cores[host], 2)
                      if cores[host] else None}
                     for host in sorted(cores)],
        "vcpu_pending_placement": unassigned,
    }


def savings(hosts, vms, policy, removed):
    """Licensing effect of removing a set of hosts."""
    before = cluster_licence(hosts, policy)
    after = cluster_licence(hosts, policy, removed)
    delta_cores = before["billable_cores"] - after["billable_cores"]
    return {
        "removed": sorted(set(removed)),
        "billable_cores_before": before["billable_cores"],
        "billable_cores_after": after["billable_cores"],
        "cores_released": delta_cores,
        "cost_before": before["cost_per_term"],
        "cost_after": after["cost_per_term"],
        "cost_avoided_per_term": round(before["cost_per_term"]
                                       - after["cost_per_term"], 2),
        "term": policy["term"],
        "currency": policy["currency"],
        "order_minimum_blocks_saving": (delta_cores == 0
                                        and after["order_minimum_applied"]),
        "ratio_after": ratio(hosts, vms, policy, removed),
    }


def summarize(hosts, vms, policy):
    """The licensing position of the cluster as it stands."""
    position = cluster_licence(hosts, policy)
    current = ratio(hosts, vms, policy)
    caveats = [
        "Commercial terms are policy inputs, not product facts: verify the "
        "per-CPU minimum, any order minimum and the price against the current "
        "agreement before using these figures to budget.",
        "Licensing is computed from CPU topology. Capacity and failover are "
        "computed from physical cores and the configured CPU ratio. A cluster "
        "can be capacity-feasible and still be licensed inefficiently.",
    ]
    if position["topology_assumed_for"]:
        caveats.append(
            "No CPU topology was supplied for "
            + ", ".join(position["topology_assumed_for"])
            + ". Each was treated as a single socket, which understates "
              "licensed cores on multi-socket hardware: add sockets and "
              "cores_per_socket to the inventory.")
    if position["minimum_padding_cores"]:
        caveats.append(
            f"{position['minimum_padding_cores']} cores are billed only "
            f"because of the per-CPU minimum. Those cores are paid for and "
            f"cannot run a workload, so hosts below the minimum are the "
            f"cheapest to retire.")
    if not policy["cost_per_core_term"]:
        caveats.append("No price was supplied, so only core counts are "
                       "reported. Cost figures stay at zero rather than being "
                       "estimated.")
    return {"policy": {key: policy[key] for key in
                       list(DEFAULT_POLICY) + ["notes", "source"]},
            "position": position, "ratio": current, "caveats": caveats}
