# MCP Scanner Docker

`scanner-docker` es el MCP portable recomendado para Codex, Claude o VS Code. No ejecuta binarios locales: llama a la API Docker del scanner y deja que el `worker` ejecute herramientas dentro del contenedor.

## Flujo

```text
agente/skill -> scanner-docker MCP -> API Docker :8001 -> worker Docker -> resultados
```

El MCP legacy `scanner` sigue existiendo para compatibilidad WSL/local, pero no es el flujo recomendado para equipos nuevos.

## Requisitos

- Stack Docker levantado con `scripts/docker/aba-docker-wsl up`.
- API disponible en `http://localhost:8001`.
- El artefacto a subir debe existir en el filesystem del host donde corre el cliente MCP.

## Registro En Codex

```bash
codex mcp add scanner-docker -- "$PWD/bin/start-scanner-docker-mcp"
```

Si la API usa otra URL:

```bash
SCANNER_DOCKER_API_BASE_URL=http://localhost:8001 \
codex mcp add scanner-docker -- "$PWD/bin/start-scanner-docker-mcp"
```

Reinicia la sesión de Codex/VS Code después de registrar el MCP.

## Herramientas Expuestas

- `docker_healthcheck`: valida API Docker.
- `list_projects` y `create_project`: gestionan proyectos.
- `submit_scan`: sube un artefacto y encola un job.
- `job_status`, `job_events` y `cancel_job`: operan jobs.
- `get_report` y `get_analysis`: leen salidas consolidadas.
- `list_artifacts`, `read_artifact` y `search_artifacts`: consultan evidencia persistida.
- `get_observables`: lee buckets `domains`, `urls`, `endpoints`, `ips` y `secrets`.
- `review_embedded_apk` y `review_embedded_artifact`: crean revisiones manuales desde firmware.

## CLI Equivalente

```bash
scripts/docker/aba-docker-wsl scan apk ./app.apk --project Demo --external-tools
scripts/docker/aba-docker-wsl scan firmware ./fw.zip --project Router --auto-embedded
scripts/docker/aba-docker-wsl scan msi ./setup.msi --project MSI-Demo
scripts/docker/aba-docker-wsl scan msix ./app.msix --project MSIX-Demo
scripts/docker/aba-docker-wsl scan appxbundle ./suite.appxbundle --project AppX-Demo
```

Opciones útiles:

- `--external-tools`: habilita herramientas externas como MobSF si aplica.
- `--no-external-tools`: fuerza omisión de herramientas externas.
- `--intelligence`: habilita revisión IA del job.
- `--auto-embedded`: autoanaliza artefactos embebidos cuando la lane lo soporta.
- `--context "texto"`: agrega contexto humano al job.

## Guardrails

- No usar `scanner-docker` para ejecutar `jadx`, `apktool`, `strings`, `gitleaks` u otros binarios locales.
- No lanzar escaneos desde agentes salvo instrucción explícita del usuario.
- Para análisis custom, primero leer `report`, `analysis`, artefactos y observables persistidos; lanzar un nuevo job solo si falta evidencia.
