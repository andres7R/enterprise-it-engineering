# Cloud Migration Toolkit

**Project 001 · v0.2.0 · Andrés Ramírez**

[Español](README.es.md) · [Architecture](docs/architecture.md) · [Portfolio](../../README.md)

Offline VMware-to-OpenStack planning assessment. No live connections, credentials or infrastructure changes. All fixtures are independently generated with documentation-only IP ranges.

## Migration Studio

Interactive local dashboard with quota controls, synthetic CSV upload, capacity visualization, filters, dependency-aware wave planning and report downloads. See the [operator guide](docs/studio.md).

Requires Python 3.11+ for the dashboard only; the command line toolkit
below runs on Python 3.10+ with no third-party dependencies.

```bash
python -m pip install -r requirements-studio.txt
python -m streamlit run studio.py
```

## CLI quick start

Python 3.10+; no third-party dependencies. From this project directory:

```bash
python migration_toolkit.py --vms examples/vms.csv --flavors examples/flavors.csv --networks examples/networks.csv --quotas examples/quotas.json --output reports
python -m unittest discover -s tests -p 'test_toolkit.py' -v
```

## Inputs and results

CSV headers are exact; inspect the examples for the schema. Resources are positive integers; quotas are nonnegative available capacity (vCPU, MiB RAM, GiB storage). Flavor selection minimizes CPU excess, then RAM excess, then name. IPs are retained and checked per target network. JSON contains capacity and warnings; CSV contains VM assessments. Existing reports are not overwritten. Exit codes: 0 clean, 1 input/output error, 2 planning blockers or quota warnings.

Expected demonstration: 3 VMs, 0 blocked, 8 allocated vCPUs, 16,384 MiB RAM, 200 GiB storage. Remaining: 8 vCPUs, 16,384 MiB RAM, 300 GiB storage.

## Limitations

Ready for review is not approval. No live quota, IP occupancy, hypervisor compatibility, firmware, HA, performance, storage overhead, downtime or rollback validation. One IP per VM. Capacity includes blocked VMs; missing flavors make demand a lower bound. Never commit real inputs or reports. [Security policy](../../SECURITY.md) · [MIT license](../../LICENSE).
