# Laboratorio de Detección de Amenazas

**Proyecto 002 · v1.0.0 · Andrés Ramírez**

[English](README.md) · [Arquitectura](docs/architecture.md) · [Contrato de campos](docs/ocsf-mapping.md) · [Flujo de trabajo](docs/detection-engineering.md) · [Integraciones](docs/integrations.md) · [Portafolio](../../README.es.md)

Motor de detección como código: telemetría de cuatro fuentes normalizada a un
contrato canónico único, dieciséis reglas con sus propias pruebas positivas y
negativas, puntuación de riesgo determinista contra el contexto del activo,
correlación de incidentes a lo largo de la cadena ATT&CK y entrega al SIEM, al
canal de chat y a la cola de tickets. Estándares aplicados: hallazgos **OCSF
1.9** (Detection Finding, class_uid 2004), correlaciones **Sigma 2.0** y
**ATT&CK Enterprise v19**.

Solo telemetría sintética creada desde cero con direcciones de documentación
(RFC 5737) y organizaciones ficticias. Sin conexiones en vivo, credenciales ni
datos de producción.

## Inicio rápido

Python 3.10+, sin dependencias externas.

```bash
python detection_engine.py validate                 # esquema y metadatos
python detection_engine.py test                     # cada regla contra sus fixtures
python detection_engine.py run \
    --linux-auth examples/auth.log \
    --web-access examples/access.log \
    --windows-security examples/windows-security.jsonl \
    --firewall examples/firewall.jsonl \
    --assets examples/assets.json \
    --suppressions examples/suppressions.json \
    --output reports
python detection_engine.py export --format all --output build
python -m unittest discover -s tests -v
```

Demostración esperada: 131 eventos normalizados, 16 reglas evaluadas, 25
hallazgos, 6 incidentes, riesgo máximo de incidente 100, 2 hallazgos suprimidos
por una excepción de evaluación autorizada y 1 supresión vencida reportada en
lugar de aplicada.

## Qué contiene el conjunto de datos

Una intrusión completa, redactada para ejercitar todos los tipos de regla:
escaneo del perímetro, sondeo web de traversal e inyección, subida de web shell,
fuerza bruta SSH con autenticación exitosa, password spraying en Windows, acceso
privilegiado desde una red no vista antes, sondeo de sudo, lectura de
`/etc/shadow`, creación de cuenta y promoción a grupo privilegiado, persistencia
por cron, servicios de auditoría detenidos, registro de eventos de Windows
borrado y una transferencia de salida de gran volumen. El motor lo reconstruye
como incidentes con cadena de ataque ordenada, no como veinticinco alertas
aisladas.

## Catálogo de reglas

| Tipo | Reglas | Qué detecta |
|---|---|---|
| `match` | DET-0006, 0008, 0009, 0010, 0012, 0014 | evidencia de un solo evento |
| `threshold` count | DET-0001, 0003, 0007, 0013 | repetición en una ventana |
| `threshold` distinct | DET-0004, 0011 | dispersión entre cuentas o puertos |
| `threshold` sum | DET-0015 | volumen de salida acumulado |
| `sequence` | DET-0002, 0005 | etapas ordenadas dentro de una ventana |
| `first_seen` | DET-0016 | un valor nuevo para la entidad |

Cada regla lleva severidad y confianza como campos separados, mapeo ATT&CK, nota
de triaje, runbook asociado, falsos positivos conocidos y fixtures. Una regla
sin al menos una prueba positiva y una negativa no carga: ese rechazo es el
punto central del catálogo.

## Integraciones

Elasticsearch y OpenSearch (`_bulk`), Splunk HEC, Microsoft Sentinel Logs
Ingestion, Slack, Microsoft Teams, Jira Cloud, ServiceNow Security Incident
Response y webhooks genéricos. La entrega es simulada por defecto, los secretos
son referencias `${env:NOMBRE}` resueltas al momento del envío, las cabeceras de
autorización se redactan en los registros y cada destino tiene su propio umbral
de severidad.

El contenido de plataforma se genera en lugar de mantenerse a mano: reglas base
y de correlación Sigma 2.0, KQL para Sentinel/Defender, SPL para Splunk y una
capa para ATT&CK Navigator. Cuando una regla no se puede traducir con fidelidad
—la agregación `sum` y las líneas base `first_seen` no tienen equivalente en
Sigma— el manifiesto registra la brecha en lugar de publicar una regla con
pérdida semántica.

## Despliegue

`automation/` contiene un servicio y temporizador systemd endurecidos, una
variante con cron y un playbook de Ansible que instala el motor en un colector,
configura el temporizador y verifica el catálogo de reglas en el destino antes
de terminar.

## Resultados y códigos de salida

`findings.ocsf.ndjson`, `suppressed.ocsf.ndjson`, `findings.csv` con prefijos de
fórmula neutralizados, `incidents.json`, `run-summary.json`, `soc-report.md`,
`attack-coverage.md`, `attack-navigator-layer.json` y `delivery-log.json`. Los
informes existentes nunca se sobrescriben sin `--overwrite`. Códigos de salida:
0 limpio, 1 error de entrada o entrega, 2 hallazgos por encima del umbral.

## Limitaciones

Listo para triaje no es un veredicto. Las líneas base son relativas al conjunto
de datos, por lo que una ventana corta hace que todo parezca nuevo. No hay
enriquecimiento de inteligencia de amenazas, geolocalización ni identidad. La
detección de secuencias reporta la primera cadena que califica por entidad. El
mapeo OCSF es un subconjunto documentado, no conformidad total. Los informes de
cobertura imprimen las tácticas sin cobertura en cada ejecución, porque una
táctica descubierta es un pendiente del backlog y no un silencio que deba
descubrirse durante un incidente. Nunca apunte esto a registros de producción
sin autorización del responsable del activo. [Política de seguridad](../../SECURITY.md) · [Licencia MIT](../../LICENSE).
