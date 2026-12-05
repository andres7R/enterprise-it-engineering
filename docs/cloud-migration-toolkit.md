# Cloud Migration Toolkit

Status: offline MVP implemented. See [project documentation](../01-cloud-computing/cloud-migration-toolkit/README.md).

## Objective

Offline assessment of synthetic VMware inventories for hypothetical OpenStack migrations. No live writes or employer data.

## MVP

Import CSV inventories, target flavors and network mappings; validate inputs and duplicate addresses; recommend compatible flavors; compare aggregate compute and storage needs against supplied quotas; export JSON and CSV reports. Python CLI with unit tests and independently generated fixtures.

```mermaid
flowchart TD
 A[Synthetic inventory] --> B[Validation]
 C[Target resources] --> B
 B --> D[Assessment engine]
 D --> E[Migration report]
```

## Acceptance criteria

Deterministic recommendations, explicit input errors, network-scoped duplicate IP checks and insufficient capacity warnings. Positive and negative test cases. Live integrations are future work.
