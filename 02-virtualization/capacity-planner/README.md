# Virtualization Capacity Planner

**Andrés Ramírez · v0.2.0 · Enterprise IT Engineering**

[Español](README.es.md) · [Architecture](docs/architecture.md) · [Licensing](docs/licensing.md)

Offline planning for cluster capacity, host failure, per-core licensing and consolidation. Answers three questions from one static inventory: does the cluster survive a host loss, how many cores is it paying to license, and which hosts could be retired without breaking either. No hypervisor connection, credentials or production data. Python 3.10+; standard library only.

## Quick start

From this directory:

```bash
# Capacity and failover only
python capacity.py examples/cluster.json
python capacity.py examples/cluster.json --reserve 20 --cpu-ratio 2 --growth 25

# Capacity, licensing and a consolidation plan, with written reports
python capacity.py examples/cluster-telco.json --cpu-ratio 6 \
    --licensing examples/licensing.json --plan --output reports

# What stricter redundancy costs, and the other objective
python capacity.py examples/cluster-telco.json --cpu-ratio 6 \
    --licensing examples/licensing.json --plan --redundancy 2 --output reports-n2
python capacity.py examples/cluster-telco.json --cpu-ratio 6 \
    --licensing examples/licensing.json --plan --objective efficiency \
    --output reports-efficiency

python -m unittest discover -s tests -v
```

Input JSON contains hosts (id, vcpu, ram_mib, storage_gib, and optionally sockets and cores_per_socket) and VMs (id, host and the same resource fields). When CPU topology is supplied it must agree with the physical core count, because licensing is billed on topology while capacity is computed from cores. Host vcpu means physical cores; VM vcpu means allocated virtual CPUs. Storage is host-local usable capacity before the configured reserve. All resource values are positive integers. The CPU ratio is an explicit planning assumption, not a performance guarantee.

Output includes effective capacity, projected demand, baseline, each single-host failure, and single-host removal candidates that also pass a second failure from the proposed placement. Exit 0: baseline and N+1 feasible under the model; 2: not feasible; 1: invalid input.

The synthetic four-host demo has 20 allocated vCPUs and four individually
feasible consolidation candidates at default policy. Candidates are
alternatives, not a simultaneous removal plan.

## Licensing and consolidation

With `--licensing`, the report adds licensed cores, the cores billed only
because each socket is charged at the contractual minimum, the achieved
vCPU-per-core ratio against a target, and the cost. With `--plan` it adds a
greedy multi-host retirement sequence that holds redundancy and the ratio
target at every step, the virtual machines that move, and the dimension that
stops it going further.

On the bundled nine-host mixed-generation cluster (440 physical cores, 464
licensed, 96 VMs) the two objectives disagree about how to save the same money:

| Objective | Redundancy | Hosts retired | Cores released | Padding left |
|---|---|---|---:|---:|
| `cores` | N+1 | 1 modern host | 64 | 12 |
| `efficiency` | N+1 | 2 legacy hosts | 64 | 0 |
| `cores` | N+2 | none | 0 | 24 |

Same invoice saving in the first two rows, two fewer physical machines in the
second. The third row is what N+2 costs. Commercial figures come entirely from
the policy file and are laboratory placeholders — see
[docs/licensing.md](docs/licensing.md).

## Boundaries

Greedy placement can reject a feasible arrangement, and the greedy retirement order is a lower bound rather than a maximum. Allocated resources, not observed utilization. No affinity rules, shared storage, NUMA, network constraints or real HA verification. Licensing figures are only as good as the supplied policy: verify every commercial term against the current agreement. Never treat a result as an authorization to shut down a host. See [security policy](../../SECURITY.md).
