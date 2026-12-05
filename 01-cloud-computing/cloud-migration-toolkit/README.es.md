# Cloud Migration Toolkit

**Proyecto 001 · MVP v0.1.0 · Andrés Ramírez**

[English](README.md) · [Arquitectura](docs/architecture.md)

Evaluación offline de migraciones hipotéticas VMware a OpenStack. Datos ficticios, sin conexión a producción. Python 3.10+, sin dependencias externas.

```bash
python migration_toolkit.py --vms examples/vms.csv --flavors examples/flavors.csv --networks examples/networks.csv --quotas examples/quotas.json --output reports
python -m unittest discover -s tests -v
```

Genera assessment.json y assessment.csv. Resultado esperado: 3 VM, 0 bloqueadas, 8 vCPU, 16 GiB RAM y 200 GiB de almacenamiento. Detecta conflictos de IP por red, mappings ausentes, flavors incompatibles y cuotas insuficientes. Salida 0 sin alertas, 1 error, 2 bloqueos o alertas. No sobrescribe informes.

No realiza migraciones ni valida compatibilidad real. Consulta el [contrato y limitaciones](README.md).
