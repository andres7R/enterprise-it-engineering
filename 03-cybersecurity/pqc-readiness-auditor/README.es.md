# Auditor de Preparación Post-Cuántica

**Proyecto 004 · v1.0.0 · Andrés Ramírez**

[English](README.md) · [Arquitectura](docs/architecture.md) · [Portafolio](../../README.es.md)

Inventario criptográfico y planificación de la migración post-cuántica.
Descubre algoritmos en certificados X.509, endpoints TLS en vivo, política SSH
y código fuente; clasifica cada uno frente a **NIST IR 8547** (final, 27 de
octubre de 2026); cuantifica la exposición de tipo *harvest now, decrypt later*
con la **desigualdad de Mosca**; emite un **CBOM CycloneDX 1.6**; y programa
olas de migración contra las fechas publicadas en lugar de trimestres
inventados.

El análisis de X.509 es un lector DER mínimo sin dependencias externas, porque
los hosts que más necesitan auditoría son aquellos donde instalar un paquete es
una solicitud de cambio.

## Inicio rápido

Python 3.10+, sin dependencias externas.

```bash
python pqc_audit.py deadlines
python pqc_audit.py classify --algorithm RSA --size 2048
python pqc_audit.py audit \
    --certs 'examples/certs/*.pem' \
    --ssh-config examples/ssh/sshd_config \
    --ssh-config examples/ssh/ssh_config \
    --source examples/source \
    --policy examples/policy.json \
    --output reports --today 2026-12-05

# El sondeo TLS en vivo es opcional y se niega a ejecutarse sin autorización
python pqc_audit.py scan-tls --target internal.lab.example:443 \
    --authorized --output reports

python -m unittest discover -s tests -v
```

Demostración esperada: 19 activos criptográficos inventariados a partir de 6
certificados, 13 directivas de política SSH y 12 referencias en código; 6
activos vulnerables a la computación cuántica; 3 hallazgos explotables hoy; 1
política SSH con capacidad híbrida acreditada; y una exposición de 4.43 años
frente a una obligación de retención de datos de diez años.

## Las fechas que lo gobiernan

| Fecha | Requisito | Fuente |
|---|---|---|
| 2026-09-21 | Validaciones FIPS 140-2 movidas a la lista histórica del CMVP | NIST CMVP |
| 2026-12-31 | Los Estados miembros de la UE deben haber iniciado la transición | Hoja de ruta de la Comisión Europea |
| 2027-01-01 | Las nuevas adquisiciones de seguridad nacional deben soportar PQC | NSA CNSA 2.0 |
| 2030-12-31 | Criptografía de clave pública vulnerable: obsoleta | NIST IR 8547 |
| 2031-12-31 | Firmas post-cuánticas en sistemas federales de alto impacto | IR 8547, EO 14412, OMB M-26-15 |
| 2033-12-31 | CNSA 2.0 exclusivo en sistemas operativos y nube | NSA CNSA 2.0 |
| 2035-12-31 | Criptografía de clave pública vulnerable: prohibida | NIST IR 8547, NSM-10 |

Ninguna de estas fechas es una predicción sobre computación cuántica. Son un
calendario que ya gobierna las compras y las auditorías.

## Qué produce

| Artefacto | Contenido |
|---|---|
| `pqc-readiness.md` | la evaluación, con cada fecha atribuida a su fuente |
| `cbom.cdx.json` | CBOM CycloneDX 1.6: activos de algoritmo, certificado y protocolo con dependencias |
| `inventory.json` | cada activo descubierto con su clasificación en dos ejes |
| `migration-waves.json` | hallazgos agrupados por la fecha que los gobierna |
| `findings.csv` | a prueba de inyección de fórmulas, para los responsables |
| `metrics.prom` | métricas Prometheus, porque la agilidad es una tendencia |

Códigos de salida: 0 limpio, 1 error de entrada, 2 hay activos vulnerables a la
computación cuántica, 3 hay hallazgos explotables hoy.

## Integraciones

Elasticsearch para la serie temporal del inventario, Slack para el estado de
preparación, Jira para una incidencia por ola de migración y un archivo de
texto Prometheus para el node exporter. Simulado por defecto, secretos como
referencias `${env:NOMBRE}`.

## Limitaciones

El descubrimiento es evidencia de lo que está configurado y referenciado, no
prueba de lo que se ejecuta: una coincidencia en el código significa que la
primitiva aparece, y la alcanzabilidad requiere confirmación. El sondeo TLS
registra una conexión negociada desde un cliente, no el conjunto completo que
el servidor soporta. Los módulos de hardware, el firmware, los dispositivos
embebidos y los servicios de terceros quedan fuera de alcance salvo que expongan
un endpoint TLS, y ahí suele estar la parte más difícil de la migración. Los
identificadores de objeto de ML-KEM y ML-DSA deben verificarse contra el
registro vigente antes de usarse en una declaración de conformidad, y toda fecha
citada debe comprobarse contra su documento fuente antes de comprometer un
programa. [Política de seguridad](../../SECURITY.md) · [Licencia MIT](../../LICENSE).
