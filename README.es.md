# Enterprise IT Engineering

**Diseño, protección y automatización de infraestructura tecnológica empresarial.**

[English](README.md) · [Hoja de ruta](docs/ROADMAP.md) · [Política de seguridad](SECURITY.md) · [Arquitectura de seguridad](docs/SECURITY-ARCHITECTURE.md) · [Modelo de amenazas](docs/THREAT-MODEL.md) · [Mapeo de controles](docs/COMPLIANCE-MAPPING.md)

Portafolio profesional independiente de **Andrés Ramírez**, Cloud & Cybersecurity Engineer. Los proyectos utilizan código independiente, datos sintéticos y laboratorios autorizados. No representan implementaciones corporativas.

## Estado

Versión 0.5.0: seis proyectos implementados y 36 planificados. El dominio de
ciberseguridad es el más profundo: cuatro herramientas con forma de producto,
309 pruebas unitarias e integraciones salientes que permanecen simuladas hasta
que alguien las habilita explícitamente.

| Proyecto | Qué hace | Estándares que aplica |
|---|---|---|
| [Laboratorio de Detección de Amenazas](03-cybersecurity/threat-detection-lab/README.es.md) | motor de detección como código con normalización multi-fuente, correlación de incidentes y entrega al SIEM | OCSF 1.9, Sigma 2.0, ATT&CK v19 |
| [Gestión de Exposición](03-cybersecurity/exposure-management/README.es.md) | priorización de vulnerabilidades informada por amenazas, olas de remediación y VEX | CVSS v3.1, EPSS, CISA KEV, SSVC según BOD 26-04, VEX CycloneDX 1.6 |
| [Auditor de Preparación Post-Cuántica](03-cybersecurity/pqc-readiness-auditor/README.es.md) | inventario criptográfico, CBOM y planificación de la migración post-cuántica | NIST IR 8547, CNSA 2.0, CBOM CycloneDX 1.6 |
| [Auditor de Seguridad de Agentes de IA](03-cybersecurity/ai-agent-security-auditor/README.es.md) | revisión de configuraciones MCP y manifiestos de herramientas en entornos agénticos | OWASP MCP Top 10, OWASP Agentic Top 10, SARIF 2.1.0 |
| [Planificador de Capacidad y Licenciamiento](02-virtualization/capacity-planner/README.es.md) | capacidad de clúster, tolerancia N+1/N+2, licenciamiento por core y planes de consolidación | política de licenciamiento por core |
| [Cloud Migration Toolkit](01-cloud-computing/cloud-migration-toolkit/README.es.md) | evaluación offline VMware a OpenStack y planificación de olas | — |

## Reglas de ingeniería compartidas

Núcleos deterministas con el reloj y la red como parámetros, de modo que las
mismas entradas siempre producen la misma salida y CI nunca depende de un
tercero. Fixtures sintéticas creadas desde cero. Integraciones salientes que
muestran la petición que harían y no envían nada hasta pasar `--send`.
Credenciales solo por referencia de entorno, redactadas en todos los
registros. Limitaciones declaradas en la propia salida, no solo en el README.

## Privacidad

No se publicarán datos de producción, información confidencial, credenciales, documentos internos ni código propietario. Las pruebas y limitaciones se documentarán con transparencia.

[Licencia MIT](LICENSE)
