# Estado Actual Del Scanner

Ultima actualizacion: 2026-06-24.

## Punto Seguro

- Git local inicializado en rama `main`.
- Baseline recuperado: `b50117a` (`chore: establish recovered scanner baseline`).
- No hay remoto configurado y no se debe hacer push sin instruccion explicita.

## Runtime Principal

- Runtime recomendado: Docker Compose desde WSL.
- WSL/systemd queda como modo legacy.
- El codigo de `api`, `worker` y `web` se copia dentro de las imagenes Docker durante build.
- El repo no esta montado en caliente dentro de `/app`.
- Para aplicar cambios de codigo: editar en WSL, reconstruir imagen y recrear servicio.

## Estado Docker Observado

Validado el 2026-06-03:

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
- No hay planes activos de Docker/MCP.

## Estado De Fixes MSI/Binarios

- Implementado en codigo/config y reconstruido en Docker.
- `secret_scan` en Docker carga `max_binary_strings_bytes=33554432` y `max_binary_strings=100000`.
- `capa`/`floss` ya no se ejecutan directamente sobre contenedores MSI.
- `floss` se omite en archivos mayores a su limite practico.
- Worker Docker tiene `capa-rules` en `/opt/scanner/capa-rules`.
- Limpieza universal MSI/Wix/DigiCert actualizada.

## Pendientes Conocidos

- Lanzar un nuevo escaneo MSI solo con autorizacion explicita.
- Validar con resultado nuevo que dominios, URLs, endpoints y secretos reales queden visibles.
- Si el nuevo MSI confirma el fix, mover el plan MSI/binarios a `docs/change-control/completed/`.
- Probar end-to-end un escaneo APK pequeno desde script o MCP solo cuando el usuario lo autorice.

## Reglas Operativas

- No lanzar escaneos salvo instruccion explicita.
- No modificar resultados persistidos manualmente.
- No meter `docker-data/`, `.env.docker`, caches, venvs o binarios descargados al historial Git.
- Para cambios grandes, mantener un plan MD activo y actualizarlo antes de cerrar la sesion.
