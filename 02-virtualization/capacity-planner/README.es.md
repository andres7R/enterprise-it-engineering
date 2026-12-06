# Virtualization Capacity Planner

**Andrés Ramírez · v0.1.0**

[English](README.md) · [Arquitectura](docs/architecture.md)

Herramienta offline de planificación de capacidad, tolerancia a fallos N+1 y consolidación de hosts. Python 3.10+, sin dependencias externas.

```bash
python capacity.py examples/cluster.json --reserve 15 --cpu-ratio 2 --growth 0
python -m unittest discover -s tests -v
```

Evalúa cada fallo de host, propone destinos para las VM evacuadas y comprueba si retirar un host conserva tolerancia a un fallo adicional. Los candidatos son alternativas independientes. El almacenamiento se modela como local; no valida rendimiento real, afinidad, licencias ni migración en vivo. Datos ficticios exclusivamente. Salida 0: N+1 viable bajo el modelo; 2: no viable; 1: entrada inválida.
