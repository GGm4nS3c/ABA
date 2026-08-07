# Estado Actual Del Scanner

Ultima actualizacion: 2026-07-17.

## Punto Seguro

- Git local inicializado en rama `main`.
- Baseline recuperado: `b50117a` (`chore: establish recovered scanner baseline`).
- Remoto configurado: `origin=https://github.com/GGm4nS3c/ABA.git`.
- Ultimo commit local observado: `3a878c4` (`fix: allow docker web port in api cors`).
- La rama `main` esta cinco commits por delante de `origin/main` y el worktree contiene cambios de varios planes; no agruparlos en un commit sin revisar alcance.

## Runtime Principal

- Runtime recomendado: Docker Compose desde WSL.
- WSL/systemd queda como modo legacy.
- El codigo de `api`, `worker` y `web` se copia dentro de las imagenes Docker durante build.
- El repo no esta montado en caliente dentro de `/app`.
- Para aplicar cambios de codigo: editar en WSL, reconstruir imagen y recrear servicio.

## Estado Docker Observado

Validado el 2026-07-17:

- `web`: healthy en `http://localhost:${WEB_PORT:-3443}`; en esta maquina `WEB_PORT=3443`.
- `api`: healthy en `http://localhost:8001/api/v1/health`.
- `worker`: healthy.
- `postgres`: healthy.
- `redis`: healthy.
- `minio`: disponible; no bloqueante mientras `storage.backend=filesystem`.
- `mobsf`: integrado al compose base como servicio separado en `http://localhost:8000`.

Montajes relevantes:

- `/home/ggm4n/scanner-tooling/docker-data/config` -> `/app/config`.
- `/home/ggm4n/scanner-tooling/docker-data/results` -> `/data/results`.

## Configuracion Relevante

- Docker usa `storage.backend: filesystem`.
- `SCANNER_RESULTS_ROOT=/data/results`.
- `SCANNER_CONFIG_DIR=/app/config`.
- IA/Codex esta desactivada por defecto en Docker.
- MobSF se consume por red interna Docker desde `http://mobsf:8000`; requiere API key local en `.env.docker`, Settings o config local ignorada.

## Planes Activos

- `docs/change-control/active/2026-06-03-msi-binary-observable-fixes.md`
- `docs/change-control/active/2026-07-09-observable-noise-filtering.md`
- `docs/change-control/active/2026-07-10-apk-post-persist-stall.md`
- `docs/change-control/active/2026-07-10-safe-job-deletion-cancellation.md`

## Estado De Fixes MSI/Binarios

- Implementado en codigo/config y reconstruido en Docker.
- `secret_scan` en Docker carga `max_binary_strings_bytes=33554432` y `max_binary_strings=100000`.
- `capa`/`floss` ya no se ejecutan directamente sobre contenedores MSI.
- `floss` se omite en archivos mayores a su limite practico.
- Worker Docker tiene `capa-rules` en `/opt/scanner/capa-rules`.
- Limpieza universal MSI/Wix/DigiCert actualizada.

## Soporte MSIX/AppX

- Implementado para `.msix`, `.appx`, `.msixbundle` y `.appxbundle`.
- Clasifica por manifiestos internos y enruta a `binary_smoke_test` sin ejecutar el paquete.
- Materializa ZIP de forma segura e inventaria identidad, publisher, capabilities, full trust, aplicaciones, dependencias, firma y PE embebidos.
- Persiste `script-results/tool-outputs/windows-package/analysis.json` y expone una card especifica en Results.
- `capa` y FLOSS se aplican a PE extraidos con limites, no al contenedor MSIX/AppX.
- Validado dentro de Docker: core 45/45, MCP 102/102, API 20/20 y worker 2/2.
- Plan cerrado en `docs/change-control/completed/2026-07-17-msix-appx-support.md`.

## Estado De Build Docker

- Las dependencias del sistema del worker y las herramientas descargadas estan separadas en capas.
- Descargas externas con reintentos, `.part`, timeout y HTTP/1.1.
- Syft 1.27.1 y Grype 0.96.0 fueron verificados dentro del worker.
- `api`, `worker` y `web` fueron recreados y estan healthy.

## Pendientes Conocidos

- Lanzar un nuevo escaneo MSI solo con autorizacion explicita.
- Validar con resultado nuevo que dominios, URLs, endpoints y secretos reales queden visibles.
- Si el nuevo MSI confirma el fix, mover el plan MSI/binarios a `docs/change-control/completed/`.
- Probar end-to-end un escaneo APK pequeno desde script o MCP solo cuando el usuario lo autorice.
- Validar MSIX/AppX con una muestra real solo cuando el usuario autorice un nuevo escaneo.
- Tratar en un cambio separado las vulnerabilidades npm preexistentes reportadas durante el build web.

## Reglas Operativas

- No lanzar escaneos salvo instruccion explicita.
- No modificar resultados persistidos manualmente.
- No meter `docker-data/`, `.env.docker`, caches, venvs o binarios descargados al historial Git.
- Para cambios grandes, mantener un plan MD activo y actualizarlo antes de cerrar la sesion.
