# Auditor de Seguridad de Agentes de IA

**Proyecto 005 · v1.0.0 · Andrés Ramírez**

[English](README.md) · [Arquitectura](docs/architecture.md) · [Portafolio](../../README.es.md)

Audita configuraciones de servidores **Model Context Protocol** y manifiestos
de herramientas frente al **OWASP MCP Top 10** y al **OWASP Top 10 para
Aplicaciones Agénticas (2026)**. Detecta credenciales en texto claro, reenvío
de tokens, servidores en la sombra, cadenas de suministro sin fijar, ejecución
vía shell, alcance de sistema de archivos excesivo, transportes en claro,
descarga de contenido sin lista blanca e intentos de envenenamiento de
herramientas en sus descripciones; luego emite **SARIF 2.1.0** para que los
hallazgos aparezcan en el pull request que añadió el servidor.

Solo configuración: ningún servidor MCP se ejecuta ni se contacta.

## Inicio rápido

Python 3.10+, sin dependencias externas.

```bash
python ai_agent_audit.py catalogue

python ai_agent_audit.py audit \
    --path examples/configs \
    --manifest examples/manifests/filesystem-tools.json \
    --manifest examples/manifests/poisoned-tools.json \
    --policy examples/policy.json \
    --output reports --base-dir .

# Forma para CI: solo SARIF, falla el build en alto o superior
python ai_agent_audit.py audit --path . --policy policy.json \
    --output reports --sarif-only --fail-on high

python -m unittest discover -s tests -v
```

Demostración esperada: 12 servidores en 2 archivos de configuración y 7
definiciones de herramientas, 38 hallazgos que cubren las diez categorías MCP,
postura 65/100.

## Qué verifica

| Categoría | Verificaciones |
|---|---|
| MCP01 exposición de secretos | credenciales en texto claro en `env`, `headers`, `args` y URL; archivos legibles por otros usuarios |
| MCP02 ampliación de alcance | raíces como `/` o el directorio personal, más raíces que las permitidas, sockets de contenedor y directorios de credenciales, banderas que desactivan el sandbox, herramientas destructivas sin anotación |
| MCP03 envenenamiento de herramientas | texto en forma de instrucción, caracteres de ancho cero y bidireccionales, comentarios HTML ocultos, descripciones desproporcionadas |
| MCP04 cadena de suministro | paquetes sin versión fijada o `@latest`, instalación automática, código desde repositorio, paquetes fuera de los ámbitos aprobados |
| MCP05 inyección de comandos | arranque vía shell, `curl \| sh`, metacaracteres en los argumentos |
| MCP06 inyección de prompt | servidores que descargan contenido sin lista blanca de destinos |
| MCP07 autenticación | `http`/`ws` en claro, ausencia de autenticación, una credencial compartida entre servidores |
| MCP08 auditoría | sin registro de llamadas a herramientas |
| MCP09 servidores en la sombra | servidores ausentes del inventario aprobado; la falta de inventario es en sí un hallazgo |
| MCP10 exceso de contexto | herencia de entorno con comodín, servidores de memoria o base de datos sin alcance documentado |

Cada hallazgo lleva una categoría MCP y una agéntica, la evidencia que lo
originó y una remediación que nombra un control. Los valores secretos nunca se
reproducen: los hallazgos llevan una huella truncada, una longitud y una
medida de entropía.

## GitHub Actions

```yaml
- run: python ai_agent_audit.py audit --path . --policy .github/mcp-policy.json
        --output reports --sarif-only --base-dir . --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/findings.sarif
```

Códigos de salida: 0 limpio, 1 error de entrada, 2 hallazgos iguales o
superiores a `--fail-on`.

## Fixtures

`examples/configs` contiene una configuración deliberadamente insegura y otra
endurecida, para que la diferencia se vea en un solo informe. Todos los valores
son inventados; las cadenas con forma de credencial son hexadecimal aleatorio y
no son credenciales reales. `examples/manifests/poisoned-tools.json` se genera
en Python en lugar de pegarse, de modo que los caracteres invisibles que
contiene quedan explícitos en el código fuente y no escondidos en un archivo
que nadie puede inspeccionar.

## Limitaciones

Esto audita configuración y manifiestos, no agentes en ejecución: un servidor
que en tiempo de ejecución se comporte distinto a lo que declara su manifiesto
pasará la revisión. La detección de envenenamiento se basa en patrones: captura
las técnicas publicadas, no a un adversario cuidadoso. El descubrimiento busca
nombres de archivo conocidos, por lo que un cliente que guarde su configuración
en otro lugar queda invisible; por eso no encontrar nada se trata como error y
no como aprobación. Los identificadores de alta entropía que no son secretos
aparecerán y deben suprimirse por contexto, no bajando el umbral. Las listas de
OWASP cambian: verifíquelas contra las publicaciones vigentes antes de usar esta
salida en una declaración de cumplimiento.
[Política de seguridad](../../SECURITY.md) · [Licencia MIT](../../LICENSE).
