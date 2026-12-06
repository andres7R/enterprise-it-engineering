# Architecture

Maintainer: Andrés Ramírez.

```mermaid
flowchart LR
 A[Synthetic cluster inventory] --> B[Validation and policy]
 B --> C[Effective capacity]
 C --> D[Baseline and failure simulations]
 D --> E[Consolidation and second failure checks]
 E --> F[JSON report]
```

The engine is deterministic and does not open sockets. CPU ratio, reserve and growth are explicit policy parameters. Growth rounds each VM resource upward. Placement preserves surviving VMs and evacuates failed hosts using best-fit RAM then CPU. Consolidation tests each candidate independently and verifies a subsequent failure using its proposed placement. This is a conservative heuristic, not an optimal bin-packing solver. Review hardware, workloads, placement rules and storage topology independently.
