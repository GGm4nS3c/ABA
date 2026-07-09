# Preparación Y Estado Docker

Docker es el runtime recomendado del scanner cuando se ejecuta desde WSL con Docker Desktop integration.

## Servicios

El compose base levanta:

- `web`: UI Next.js en `http://localhost:${WEB_PORT:-3443}`.
- `api`: FastAPI en `http://localhost:8001`.
- `worker`: Celery con herramientas pesadas de análisis.
- `postgres`: base de datos de plataforma.
- `redis`: broker Celery y estado.
- `minio`: infraestructura S3-compatible disponible.
- `mobsf`: backend MobSF para analisis estatico APK en `http://localhost:8000`.

## Contexto Exportable

Debe entrar al contexto Docker:

- `apps/`
- `packages/`
- `mcp-server/`
- `rules/`
- `.agents/`
- `.codex/`
- `docker/`
- `config/*.example.yaml`
- `docs/`
- `AGENTS.md`, `README.md`, `CLAUDE.md`

Debe quedar fuera:

- `config/*.local.yaml`
- `.venv/`
- `node_modules/`
- `.next/`
- logs
- resultados `ABA_SCANS`
- caches de test/build
- `tools/bin/`
- muestras locales como `APKs/`, firmwares, MSI y dumps.

Las herramientas externas no se copian desde `tools/bin/`; se instalan dentro de la imagen `worker`.

## Configuración

Docker usa:

- `docker/config/platform.local.yaml`, `scanner.local.yaml` y `mobsf.local.yaml` como semillas.
- `.env.docker.example` como plantilla.
- `.env.docker` generado localmente por `scripts/docker/aba-docker-wsl init`.

Defaults principales:

- `SCANNER_REPO_ROOT=/app`
- `SCANNER_RESULTS_ROOT=/data/results`
- `SCANNER_CONFIG_DIR=/app/config`
- `SCANNER_TOOLS_DIR=/opt/scanner/tools/bin`
- `SCANNER_DOCKER_RESULTS_HOST_ROOT=<repo>/docker-data/results`
- `SCANNER_DOCKER_CONFIG_HOST_ROOT=<repo>/docker-data/config`
- `NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=/data/results=<repo>/docker-data/results`
- IA/Codex desactivada por defecto.
- MobSF integrado en compose; requiere `MOBSF_API_KEY` valida para reportar disponible en Settings.

La configuración se monta desde `docker-data/config` en `/app/config`; los cambios hechos desde Settings sobreviven a recreaciones de contenedores.

## Comandos

Arranque:

```bash
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl up
```

Rebuild de servicios propios:

```bash
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
```

Estado:

```bash
scripts/docker/aba-docker-wsl status
curl http://localhost:8001/api/v1/health
curl http://localhost:8000/api_docs
```

Validar herramientas del worker:

```bash
scripts/docker/aba-docker-wsl validate
```

## Pendientes

- Añadir servicio MCP si se quiere exponer el scanner por MCP desde Docker.
- Definir fase separada para IA/Codex dentro de Docker.
- Ejecutar prueba funcional end-to-end con un APK pequeño y confirmar resultados en `/data/results` dentro de contenedores y en `docker-data/results` desde WSL.
