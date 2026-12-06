# Planificador de Capacidad y Licenciamiento

**Andrés Ramírez · v0.2.0**

[English](README.md) · [Arquitectura](docs/architecture.md) · [Licenciamiento](docs/licensing.md)

Herramienta offline que responde tres preguntas sobre un mismo inventario
estático: si el clúster sobrevive la pérdida de un host, cuántos cores está
pagando en licencias y qué hosts podrían retirarse sin romper ninguna de las
dos. Python 3.10+, sin dependencias externas. Sin conexión al hipervisor,
credenciales ni datos de producción.

```bash
# Solo capacidad y tolerancia a fallos
python capacity.py examples/cluster.json --reserve 15 --cpu-ratio 2 --growth 0

# Capacidad, licenciamiento y plan de consolidación, con informes escritos
python capacity.py examples/cluster-telco.json --cpu-ratio 6 \
    --licensing examples/licensing.json --plan --output reports

# Lo que cuesta una redundancia más estricta, y el otro objetivo
python capacity.py examples/cluster-telco.json --cpu-ratio 6 \
    --licensing examples/licensing.json --plan --redundancy 2 --output reports-n2
python capacity.py examples/cluster-telco.json --cpu-ratio 6 \
    --licensing examples/licensing.json --plan --objective efficiency \
    --output reports-efficiency

python -m unittest discover -s tests -v
```

## Capacidad y tolerancia a fallos

Evalúa cada fallo de host, propone destinos para las VM evacuadas y comprueba
si retirar un host conserva tolerancia a un fallo adicional. Con
`--redundancy 2` evalúa además cada pareja de hosts, siempre **desde la
colocación que producen las retiradas** y no desde el inventario original:
comprobar contra la colocación anterior es el error que hace que un plan de
consolidación parezca seguro.

El inventario admite `sockets` y `cores_per_socket` por host. Cuando se
declaran deben coincidir con el número de cores físicos, porque el
licenciamiento se factura sobre la topología mientras la capacidad se calcula
sobre los cores.

## Licenciamiento por core

Con `--licensing` el informe añade los cores licenciados, los cores que se
pagan **solo** porque cada socket se factura al mínimo contractual, el ratio
vCPU por core alcanzado frente a un objetivo, y el costo. Los hosts con sockets
por debajo del mínimo son los más baratos de retirar y los más caros de
conservar, que suele ser lo contrario de cómo se decide retirar hardware.

Toda cifra comercial es un parámetro leído de un archivo: mínimo por socket,
mínimo de pedido y precio. Los valores incluidos son marcadores de laboratorio,
no una cotización. Verifíquelos contra el contrato vigente antes de presupuestar
con esta salida; el informe lo repite en cada ejecución.

## Consolidación

Con `--plan` genera una secuencia de retirada multi-host que mantiene la
redundancia y el objetivo de ratio en cada paso, lista las VM que se mueven e
identifica la dimensión que impide seguir. Dos objetivos, que son decisiones
distintas y por eso no se fusionan:

- `cores` retira el host que libera más cores licenciados.
- `efficiency` retira primero el host menos eficiente en licencia, el que paga
  por más cores que no tiene.

Sobre el clúster sintético de nueve hosts (440 cores físicos, 464 licenciados,
96 VM) ambos objetivos ahorran lo mismo por vías distintas:

| Objetivo | Redundancia | Hosts retirados | Cores liberados | Relleno restante |
|---|---|---|---:|---:|
| `cores` | N+1 | 1 host moderno | 64 | 12 |
| `efficiency` | N+1 | 2 hosts legacy | 64 | 0 |
| `cores` | N+2 | ninguno | 0 | 24 |

Mismo ahorro en la factura en las dos primeras filas, dos máquinas físicas
menos que alimentar, soportar y parchear en la segunda. La tercera fila es lo
que cuesta N+2.

## Límites

Recursos asignados, no utilización observada. La colocación voraz puede
rechazar una disposición que sí cabría, y el orden de retirada es una cota
inferior, no un máximo. Almacenamiento local: no valida datastores
compartidos, reglas de afinidad, NUMA, red, migración en vivo ni HA real. Las
cifras de licencia valen lo que valga la política suministrada. Datos
ficticios exclusivamente.

Códigos de salida: 0 N+1 viable bajo el modelo; 2 no viable; 1 entrada
inválida. Un plan es una entrada a un proceso de cambio, nunca una
autorización para apagar un host.
