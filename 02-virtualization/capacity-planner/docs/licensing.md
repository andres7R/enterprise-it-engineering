# Per-core licensing and consolidation

Maintainer: Andrés Ramírez.

## Why licensing changes the capacity question

Capacity planning asks whether the cluster survives a host loss. Per-core
licensing asks a different question that happens to have the same answer
space: how many cores is the estate paying for, and how many fewer would it
pay for if the cluster were smaller.

The two are inseparable because of how per-core licensing bills:

- Cores are licensed **per physical CPU**, with a contractual minimum per
  socket. A socket populated below that minimum is billed as if it were full.
- Retiring a host removes **its whole socket count**, not the fraction of
  capacity it was contributing. A host carrying 5% of the workload can be 11%
  of the licence bill.
- Capacity is governed by the configured vCPU-to-core ratio; licensing is
  governed by physical topology. A cluster can be comfortably
  capacity-feasible and badly licensed at the same time.

## Commercial terms are inputs

Every commercial figure is a policy value read from a file:

```json
{
  "min_cores_per_cpu": 16,
  "minimum_order_cores": 0,
  "cost_per_core_term": 300.0,
  "term": "year",
  "currency": "USD",
  "target_vcpu_per_core": 6
}
```

The defaults are a common shape, not a quotation. Per-socket minimums, order
minimums and prices change between vendors, products, renewal dates and
negotiations, so this tool reads them and never asserts them. Verify each
figure against the current agreement before anyone budgets from the output.
The report repeats that warning on every run, because a licensing number that
travels without its assumptions becomes a commitment.

## The padding that cannot run a workload

The clearest finding this produces is the gap between physical cores and
licensed cores:

| Host | Sockets | Cores per socket | Physical | Licensed | Paid for nothing |
|---|---:|---:|---:|---:|---:|
| modern | 2 | 32 | 64 | 64 | 0 |
| legacy | 2 | 10 | 20 | 32 | 12 |

Twelve cores on the legacy host are billed and cannot run anything. Hosts below
the per-socket minimum are therefore the cheapest in the fleet to retire and
the most expensive to keep — which is usually the opposite of how retirement
decisions get made, because the small old host looks harmless.

## Two objectives, deliberately not merged

`--objective cores` retires whichever host releases the most licensed cores at
each step. It maximises cores released and tends to retire modern hardware,
keeping the padded hosts.

`--objective efficiency` retires the least licence-efficient host first: the
one paying for the most cores it does not have. It may release the same or
fewer cores, but it removes the waste and leaves a fleet whose licence matches
its silicon.

On the bundled synthetic cluster both release 64 cores, and they disagree about
how:

| Objective | Hosts retired | Cores released | Padding left |
|---|---|---:|---:|
| `cores` | 1 modern host | 64 | 12 |
| `efficiency` | 2 legacy hosts | 64 | 0 |

Same saving on the invoice, two fewer physical machines to power, support and
patch in the second case. That is a decision for the operator, not for the
tool, which is why both are offered and neither is the silent default.

## Redundancy is the expensive constraint

The same cluster, planned for N+2 instead of N+1, retires nothing: the second
reserved host consumes the entire consolidation headroom. Quantifying that is
the point. "We hold N+2" and "N+2 costs us 64 licensed cores a year" are the
same statement, and only the second one can be discussed with a budget holder.

## What stops it going further

Every plan reports the binding dimension. On the bundled cluster the answer is
storage, with vCPU at 32% headroom and the ratio target nowhere near reached —
so a licensing programme on that estate is a storage conversation, not a CPU
one. Naming the dimension matters because memory, cores and disk are three
different purchase orders, and a ratio target is not a purchase at all.

## What this does not do

It does not read a hypervisor, observe utilization, model shared datastores,
affinity rules, NUMA locality, network topology or live migration constraints.
It plans from allocated resources, which is what was requested rather than
what is used, so it is conservative in the direction that matters. The greedy
search is a lower bound: a different retirement order can occasionally retire
one more host. And a plan is an input to a change process — never an
authorization to power off a host.
