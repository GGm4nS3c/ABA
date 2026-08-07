# ABA Scanner Tooling

Plataforma de análisis estático para APKs, firmware, MSI, MSIX/AppX, ELF/binarios embebidos y artefactos relacionados. El scanner combina herramientas deterministas, reglas YAML, extracción de strings/observables, MobSF integrado en Docker y revisión semántica con Codex/IA cuando el usuario la activa.

## Mapa Rápido

- `apps/scanner-web/`: consola Next.js para proyectos, jobs, resultados y settings.
- `apps/scanner-api/`: API FastAPI y WebSocket.
- `apps/scanner-worker/`: worker Celery que ejecuta análisis largos.
- `packages/scanner-core/`: orquestación, persistencia, settings, jobs, runtime y payloads.
- `mcp-server/`: adaptador MCP y runtime legado de lanes estáticos.
- `rules/`: reglas deterministas, incluyendo vulnerabilidades Android.
- `.agents/skills/`: conocimiento reutilizable para Codex/IA.
- `.codex/agents/`: perfiles de subagentes Codex.
- `scripts/docker/`: scripts Docker WSL-first.
- `scripts/ops/`: scripts legacy WSL/systemd.
- `tools/bin/`: binarios descargados o wrappers de herramientas externas.
- `docs/`: documentación humana y de onboarding.

## Quick Start Docker WSL

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}"
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
scripts/docker/aba-docker-wsl validate
```

La UI queda en `http://localhost:${WEB_PORT:-3443}`, la API en `http://localhost:8001` y MobSF en `http://localhost:8000`. El runtime recomendado es Docker Desktop con integración WSL habilitada; WSL/systemd se conserva solo como modo legacy.

## Resultados

Los resultados no se escriben dentro del repo. Por defecto se persisten en:

```text
${SCANNER_RESULTS_ROOT:-~/aba-scanner-data/results}/Project_<project_name>/<Type>_Results/<artifact_name>/
```

En Docker, los contenedores escriben en `/data/results`, montado desde `SCANNER_DOCKER_RESULTS_HOST_ROOT`. El script `scripts/docker/aba-docker-wsl init` genera esta ruta en `.env.docker`.

Dentro de cada resultado, el layout operativo esperado es:

```text
readable/
script-results/
ai-results/
report.json
analysis.json
analysis.md
run.log
```

## Documentación

- Índice principal: `docs/README.md`
- Arquitectura: `docs/architecture/overview.md`
- Contratos: `docs/contracts/`
- Deploy local y Docker prep: `docs/deployment/`
- Desarrollo y troubleshooting: `docs/development/`
- Guía para IA/Codex/Claude: `AGENTS.md`

## Runtime

Runtimes soportados:

- Docker Compose desde WSL es el runtime principal: `web`, `api`, `worker`, `postgres`, `redis`, `minio` y `mobsf`.
- WSL/systemd sigue disponible como modo legacy para compatibilidad y recuperación.
- En Docker, la IA/Codex está desactivada por defecto y MobSF corre como servicio separado del stack.
- Las rutas portables se controlan con `SCANNER_REPO_ROOT`, `SCANNER_RESULTS_ROOT`, `SCANNER_CONFIG_DIR`, `SCANNER_TOOLS_DIR` y `SCANNER_PYTHON`.

Comandos Docker:

```bash
scripts/docker/aba-docker-wsl status
scripts/docker/aba-docker-wsl logs worker
```
