# Virtualization Capacity Planner

**Andrés Ramírez · v0.1.0 · Enterprise IT Engineering**

[Español](README.es.md) · [Architecture](docs/architecture.md)

Offline planning for cluster capacity, host failure and consolidation. No hypervisor connection, credentials or production data. Python 3.10+; standard library only.

## Quick start

From this directory:

```bash
python capacity.py examples/cluster.json
python capacity.py examples/cluster.json --reserve 20 --cpu-ratio 2 --growth 25
python -m unittest discover -s tests -v
```

Input JSON contains hosts (id, vcpu, ram_mib, storage_gib) and VMs (id, host and the same resource fields). Host vcpu means physical cores; VM vcpu means allocated virtual CPUs. Storage is host-local usable capacity before the configured reserve. All resource values are positive integers. The CPU ratio is an explicit planning assumption, not a performance guarantee.

Output includes effective capacity, projected demand, baseline, each single-host failure, and single-host removal candidates that also pass a second failure from the proposed placement. Exit 0: baseline and N+1 feasible under the model; 2: not feasible; 1: invalid input.

The synthetic four-host demo has 20 allocated vCPUs and four individually feasible consolidation candidates at default policy. Candidates are alternatives, not a simultaneous removal plan.

## Boundaries

Greedy placement can reject a feasible arrangement. No affinity rules, shared storage, live utilization, licensing, NUMA, network constraints or real HA verification. Never treat a result as an authorization to shut down a host. See [security policy](../../SECURITY.md).
