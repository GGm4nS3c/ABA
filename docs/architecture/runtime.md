# Runtime

El scanner soporta dos runtimes:

- Docker Compose desde WSL: runtime principal y portable con `web`, `api`, `worker`, `postgres`, `redis`, `minio` y `mobsf`.
- WSL/systemd: runtime legacy local para compatibilidad y recuperación.

## Procesos

- API: FastAPI desde `apps/scanner-api`.
- Worker: Celery desde `apps/scanner-worker`.
- Web: Next.js desde `apps/scanner-web`.
- Redis: proceso local systemd en WSL o servicio `redis` en Docker.
- Postgres: base de datos local en WSL o servicio `postgres` en Docker.
- MinIO: servicio Docker disponible para storage S3-compatible.
- MobSF: servicio Docker para analisis estatico APK, disponible en `http://localhost:8000` y desde contenedores como `http://mobsf:8000`.
- MCP: servidor `scanner_mcp.server` arrancado por Codex cuando se usa la integración MCP.

## Entrypoints

Los entrypoints fuente viven en `scripts/ops/`:

- `aba-scannerctl`: wrapper operativo para `start`, `stop`, `restart`, `status` y `logs`.
- `load-scanner-env`: carga variables de entorno portables.
- `start-scanner-api`
- `start-scanner-worker`
- `start-scanner-web`
- `start-scanner-redis`
- `start-scanner-mcp`

`bin/` conserva shims de compatibilidad para no romper comandos existentes ni integraciones MCP antiguas.

## Variables centrales

- `SCANNER_REPO_ROOT`: raíz del repositorio.
- `SCANNER_RESULTS_ROOT`: raíz de resultados fuera de Docker, por defecto `~/aba-scanner-data/results`.
- `SCANNER_CONFIG_DIR`: directorio de configuración, por defecto `${SCANNER_REPO_ROOT}/config`.
- `SCANNER_TOOLS_DIR`: binarios externos, por defecto `${SCANNER_REPO_ROOT}/tools/bin`.
- `SCANNER_PYTHON`: Python runtime, por defecto `${SCANNER_REPO_ROOT}/mcp-server/.venv/bin/python`.

## Herramientas externas

En WSL, las herramientas descargadas viven en `tools/bin/`. Ejemplos:

- `gitleaks`
- `syft`
- `grype`
- `payload-dumper-go`
- `simg2img`
- `fsck.erofs`
- `lz4`

En Docker, las herramientas pesadas se instalan dentro de la imagen `worker` y se resuelven desde `/opt/scanner/tools/bin`. Esto incluye `jadx`, `apktool`, `gitleaks`, `trufflehog`, `syft`, `grype`, `payload-dumper-go`, `rabin2`, `avbtool`, `unpack_bootimg.py`, `binwalk`, `apkleaks`, `unblob`, `capa` y `floss`.

## Resultados

Los resultados persistidos siguen fuera del repo:

- WSL legacy: `${SCANNER_RESULTS_ROOT:-~/aba-scanner-data/results}`.
- Docker WSL: `${SCANNER_DOCKER_RESULTS_HOST_ROOT}` montado en `/data/results`.

Los links `abrir en VS Code` traducen rutas internas de Docker mediante `NEXT_PUBLIC_EDITOR_PATH_MAPPINGS`. El default recomendado es:

```bash
NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=/data/results=<repo>/docker-data/results
NEXT_PUBLIC_WSL_DISTRO_NAME=<nombre_distro_wsl>
```

No se mueven resultados existentes entre runtimes.

## Docker Compose

Arranque recomendado:

```bash
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
```

Validación mínima:

```bash
curl http://localhost:8001/api/v1/health
curl "http://localhost:${WEB_PORT:-3443}"
curl http://localhost:8000/api_docs
scripts/docker/aba-docker-wsl status
```

MobSF se levanta en el compose base. IA/Codex queda desactivada por defecto.
