# Gestión de Exposición

**Proyecto 003 · v1.0.0 · Andrés Ramírez**

[English](README.md) · [Arquitectura](docs/architecture.md) · [Política de priorización](docs/prioritization.md) · [Portafolio](../../README.es.md)

Priorización de vulnerabilidades basada en riesgo que responde una sola
pregunta por hallazgo: qué hacer, para cuándo y por qué. CVSS v3.1 se recalcula
con los requisitos de seguridad propios de cada activo, se enriquece con **CISA
KEV**, **EPSS** y **NVD 2.0**, se decide con **SSVC** en la dirección que CISA
marcó para las agencias federales con **BOD 26-04**, y luego se programa en olas
de remediación con playbooks de Ansible generados, tickets y una declaración
**VEX CycloneDX 1.6**.

Solo fixtures sintéticas. Los identificadores CVE de los ejemplos son
marcadores en el rango `CVE-2026-9xxxx`: son sintácticamente válidos y
deliberadamente no corresponden a vulnerabilidades reales, porque atribuir
datos de explotación inventados a un CVE real sería desinformación.

## Inicio rápido

Python 3.10+, sin dependencias externas.

```bash
# Puntuar una vulnerabilidad con contexto
python exposure_management.py score \
    --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --criticality critical --exposure internet --kev

# Revisar la caché de feeds incluida
python exposure_management.py feeds --cache examples/feed-cache --status

# Evaluación completa sobre el inventario sintético
python exposure_management.py assess \
    --scanner examples/scanner-export.csv \
    --sbom examples/sbom.cdx.json --sbom-asset billing-api \
    --assets examples/assets.json \
    --exceptions examples/exceptions.json \
    --cache examples/feed-cache \
    --output reports --today 2026-12-05

python -m unittest discover -s tests -v
```

Demostración esperada: 18 instancias de vulnerabilidad en 10 activos, 6 para
actuar de inmediato, 9 vencidas, 5 en el catálogo KEV de CISA, 47.1% de
cumplimiento de SLA, 4 olas de remediación, 1 hallazgo crítico correctamente
despriorizado y 2 hallazgos medios correctamente escalados.

## Actualización de feeds

```bash
python exposure_management.py feeds --cache cache --refresh \
    --scanner examples/scanner-export.csv --nvd-api-key "$NVD_API_KEY"
```

Los feeds se descargan solo con `--refresh`, se almacenan en caché y toda
evaluación lee de esa caché. Se respeta el límite publicado por NVD (seis
segundos entre peticiones anónimas, menos de un segundo con clave). Un feed
inalcanzable degrada la evaluación y queda registrado en la tabla de
procedencia del plan en lugar de abortar la ejecución; `--require-feeds`
invierte ese comportamiento cuando se necesita la garantía más fuerte.

## Qué produce

| Artefacto | Contenido |
|---|---|
| `remediation-plan.md` | el plan que un comité de cambios puede ejecutar |
| `findings.json` / `findings.csv` | el backlog completo, a prueba de inyección de fórmulas |
| `metrics.json` | decisiones, cumplimiento de SLA, antigüedad, cobertura KEV y EPSS |
| `waves.json` + `playbooks/*.yml` | trabajo programado y un playbook borrador por ola |
| `vex.cdx.json` | VEX CycloneDX 1.6 con estado de análisis y justificación |
| `burndown.json` | proyección de pendientes si todo se cierra en su fecha |
| `jira-payloads.json` | cargas de tickets, una por ola |

Códigos de salida: 0 limpio, 1 error de entrada o entrega, 2 hay elementos que
requieren acción inmediata, 3 hay elementos vencidos.

## Integraciones

Elasticsearch para tableros, Slack y Microsoft Teams para estado, Jira y
ServiceNow para el registro de cambio. Simulado por defecto, secretos como
referencias `${env:NOMBRE}` resueltas al enviar, cabeceras de autorización
redactadas en los registros y un umbral de decisión por destino para que el
canal no termine silenciado en la segunda semana.

## Por qué no basta CVSS

Cada ejecución reporta cuántas veces la severidad y la prioridad no coinciden:
hallazgos de CVSS alto que pueden esperar porque nadie los está explotando y el
activo está aislado, y hallazgos de CVSS medio que no pueden esperar porque se
están explotando contra un sistema expuesto. Ambos números se imprimen
cualquiera que sea el resultado. Si alguno fuera permanentemente cero, esta
plataforma no estaría aportando nada.

## Limitaciones

La salida del escáner se toma como dada: esto prioriza hallazgos, no los
verifica, y un falso positivo que entra es un falso positivo que sale. Los
vectores CVSS v4.0 se analizan, validan, conservan y usan para la decisión
SSVC, pero no se puntúan: el cálculo base de v4.0 requiere la tabla MacroVector
de FIRST, que es suya para distribuir, y `load_v40_table()` la acepta. EPSS solo
cubre CVE publicados, por lo que una puntuación ausente se cuenta y se reporta,
nunca se trata como baja. El árbol SSVC es la política documentada de este
laboratorio y debe reemplazarse por el árbol publicado de la organización. Los
playbooks generados son borradores: la selección de hosts, las versiones fijadas
y la política de reinicio requieren decisión humana. Las fechas límite son una
entrada a la gestión de cambios, no una aprobación. [Política de seguridad](../../SECURITY.md) · [Licencia MIT](../../LICENSE).
