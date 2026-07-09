# Exportación Docker Completa Del ABA Scanner

Este documento guía la migración Docker del scanner usando WSL como entorno de desarrollo y Docker Compose como runtime principal.

Estado al 2026-06-24: Docker Compose levanta la plataforma base con MobSF como servicio separado dentro del stack.

## Objetivo

Entregar un runtime portable con:

- `web`: interfaz Next.js.
- `api`: FastAPI.
- `worker`: Celery con herramientas pesadas de análisis.
- `postgres`: base de datos de plataforma.
- `redis`: cola Celery y eventos.
- `minio`: infraestructura S3-compatible disponible para storage.
- `mobsf`: backend MobSF para analisis estatico APK.

Defaults decididos:

- IA/Codex desactivada por defecto.
- MobSF incluido en el compose base como contenedor separado, expuesto en `http://localhost:8000`.
- Resultados persistidos en `${SCANNER_DOCKER_RESULTS_HOST_ROOT}`, montado en contenedores como `/data/results`.
- Configuración persistida en `${SCANNER_DOCKER_CONFIG_HOST_ROOT}`, montada como `/app/config`.
- WSL/systemd queda soportado como modo legacy; no es el flujo principal.

## Estado Implementado

### Estructura Docker

- `docker/Dockerfile` multi-stage con targets `api` y `worker`.
- `docker/web.Dockerfile` para Next.js en modo producción.
- `docker/config/platform.local.yaml`, `scanner.local.yaml` y `mobsf.local.yaml`.
- `.env.docker.example`.
- `scripts/docker/aba-docker-wsl` para inicializar y operar el stack.
- `.dockerignore` excluye venvs, `node_modules`, `.next`, resultados, logs y `tools/bin/`.

### Compose

`docker-compose.yml` levanta:

- `postgres`
- `redis`
- `minio`
- `mobsf`
- `api`
- `worker`
- `web`

Puertos expuestos:

- Web: `${WEB_PORT:-3443}` hacia contenedor `3000`
- API: `8001`
- Postgres: `5432`
- Redis: `6379`
- MinIO: `9000/9001`
- MobSF: `8000/1337`

### Worker Full

La imagen `worker` concentra herramientas pesadas:

- Sistema: `file`, `binutils`, `openssl`, `unzip`, `zip`, `cpio`, `e2fsprogs`, `squashfs-tools`, `erofs-utils`, `lz4`, `openjdk-17`.
- Android/APK: `jadx`, `apktool`, `aapt`, fallback `apkanalyzer`.
- Firmware/binarios: `payload-dumper-go`, `simg2img`, `fsck.erofs`, `rabin2`, `avbtool`, `unpack_bootimg.py`, `binwalk`.
- Seguridad/SBOM: `gitleaks`, `trufflehog`, `syft`, `grype`.
- Python RE: `apkleaks`, `unblob`, `capa`, `floss`.

`avbtool` y `unpack_bootimg.py` se mantienen en `docker/vendor-tools/` para evitar depender de URLs inestables durante cada build.

### Configuración

Docker usa:

- `SCANNER_REPO_ROOT=/app`
- `SCANNER_RESULTS_ROOT=/data/results`
- `SCANNER_CONFIG_DIR=/app/config`
- `SCANNER_TOOLS_DIR=/opt/scanner/tools/bin`
- `SCANNER_DOCKER_RESULTS_HOST_ROOT=<repo>/docker-data/results` en el host WSL.
- `SCANNER_DOCKER_CONFIG_HOST_ROOT=<repo>/docker-data/config` en el host WSL.
- `NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=/data/results=<repo>/docker-data/results` para que los links de VS Code traduzcan rutas internas del contenedor.
- `MOBSF_API_KEY=<api_key_local>` para que `api` y `worker` consuman MobSF por red interna Docker.
- `NEXT_PUBLIC_WSL_DISTRO_NAME=<distro_wsl>` para generar links `\\wsl.localhost\<distro>\...`.

La configuración Docker incluye limpieza de dominios con:

- `59` dominios exactos.
- `32` patrones regex.
- aplicación sobre `domains`, `urls` y `endpoints`.

## Comandos Operativos

Levantar plataforma:

```bash
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl up
```

Rebuild de servicios propios:

```bash
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
```

Si se cambia desde un volumen nombrado antiguo a `docker-data/results`, copiar los resultados antes de recrear servicios:

```bash
mkdir -p docker-data/results
docker run --rm -v scanner-tooling_scanner_results:/from -v "$PWD/docker-data/results:/to" alpine sh -lc 'cp -a /from/. /to/'
```

Validar health:

```bash
curl http://localhost:8001/api/v1/health
curl "http://localhost:${WEB_PORT:-3443}"
scripts/docker/aba-docker-wsl status
```

Validar imports:

```bash
scripts/docker/aba-docker-wsl validate
```

Validar herramientas:

```bash
scripts/docker/aba-docker-wsl validate
```

Lanzar escaneos por script:

```bash
scripts/docker/aba-docker-wsl scan apk ./app.apk --project Demo --external-tools
scripts/docker/aba-docker-wsl scan firmware ./fw.zip --project Demo --auto-embedded
scripts/docker/aba-docker-wsl scan msi ./setup.msi --project Demo
```

## Pendientes Reales

### 1. Paridad Fina WSL/Docker

Docker ya tiene defaults funcionales, pero conviene revisar si debe declarar explícitamente toda la política fina usada en WSL:

- `observable_source_filtering`
- exclusiones APK
- `interest_keywords`
- límites de materialización
- flags de herramientas externas

### 2. MobSF Integrado

MobSF ya forma parte del compose base. Corre como servicio separado, no dentro del `worker`.

Notas operativas:

- URL host: `http://localhost:8000`.
- URL interna para `api` y `worker`: `http://mobsf:8000`.
- La API key no se versiona; se define en `.env.docker` o desde Settings.
- Si MobSF no responde, el scanner debe degradar a `partial_success` o registrar limitacion, no abortar todo el analisis.

### 3. IA/Codex Opcional

IA/Codex está desactivada por defecto para evitar consumo accidental de tokens.

Si se requiere IA dentro de Docker:

- instalar Codex CLI
- montar credenciales de forma segura
- documentar límites de tokens y toggles de job

### 4. MCP En Docker

El MCP Docker-backed existe como `scanner-docker-mcp` y se registra por stdio desde el host/VS Code. No necesita servicio dentro de compose porque llama a la API Docker.

Registro recomendado:

```bash
codex mcp add scanner-docker -- "$PWD/bin/start-scanner-docker-mcp"
```

El MCP legacy `scanner-mcp` queda solo para compatibilidad WSL/local.

### 5. Prueba End-To-End

Falta una prueba funcional Docker controlada:

- Escanear un APK pequeño con IA desactivada.
- Confirmar `report.json`, `analysis.json`, `analysis.md`.
- Confirmar `readable/`, `script-results/` y observables.
- Confirmar que MobSF participa si las herramientas externas estan habilitadas y la API key es valida.
- Confirmar resultados en `/data/results` dentro del contenedor y en `docker-data/results` desde WSL/Windows.

## Aceptación De La Migración Docker

La migración se puede considerar operativa cuando:

- `docker compose up` deja `web`, `api` y `worker` healthy.
- Settings muestra herramientas disponibles.
- Un APK pequeño produce resultados completos sin IA.
- MobSF responde en `http://localhost:8000/api_docs` y desde `worker` via `http://mobsf:8000`.
- La configuración persiste entre recreaciones si se habilita el volumen de config.
- WSL/systemd sigue disponible como modo legacy sin cambiar resultados existentes.
