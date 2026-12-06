# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
 A[Synthetic cluster inventory] --> B[Validation and policy]
 B --> C[Effective capacity]
 C --> D[Baseline and failure simulations]
 D --> E[Single-host consolidation candidates]
 B --> L[Per-core licensing policy]
 L --> M[Licensed cores and ratio]
 E --> P[Greedy multi-host plan]
 M --> P
 P --> Q[Binding constraint]
 Q --> R[JSON · Markdown · CSV]
 M --> R
 D --> R
```

The engine is deterministic and does not open sockets. CPU ratio, reserve,
growth, redundancy and every licensing figure are explicit policy parameters.
Growth rounds each VM resource upward.

## Placement

`simulate` preserves surviving VMs and evacuates only the removed hosts, using
best fit on RAM then CPU. That is what a maintenance or failure event actually
does; a planner that reshuffles the whole cluster would report a feasibility
the operator cannot reproduce. It is a conservative heuristic, not an optimal
bin-packing solver, so it can reject an arrangement that would in fact fit.

## Redundancy

N+1 checks every single host loss. N+2 checks every pair, and both are
evaluated **from the placement the removals produce** rather than from the
original inventory — checking against the old placement is the mistake that
makes a consolidation plan look safe. Pair evaluation is capped at sixty
surviving hosts and refuses rather than degrading silently beyond that.

## Licensing

Licensed cores are counted per socket at the greater of the populated cores and
the contractual minimum, then floored by any order minimum. Capacity uses
physical cores and the configured ratio; licensing uses topology. The two are
reported separately because a cluster can be capacity-feasible and licensed
inefficiently at the same time. Hosts without declared topology are treated as
a single socket and named in the output, since that assumption understates
licensing on multi-socket hardware.

## Consolidation

Greedy under one of two objectives — most licensed cores released, or least
licence-efficient host first — holding redundancy and the vCPU-per-core target
at every step. Greedy is a lower bound and the report says so. Each step
records the hosts retired so far, the cores released, the ratio reached and the
virtual machines that move.

## Binding constraint

When no further host can be retired, the planner reports which dimension stops
it, measured as the worst remaining headroom across every single-host failure.
"You cannot retire another host" is not actionable; "storage has no headroom on
esx-n01 when esx-m03 is lost" is.

## Limitations

Allocated resources, not observed utilization. Local storage model: no shared
datastore, affinity or anti-affinity rules, NUMA, network constraints or live
migration validation. Commercial figures depend entirely on the supplied
policy. Review hardware, workloads, placement rules and storage topology
independently, and treat every result as an input to a change process.
