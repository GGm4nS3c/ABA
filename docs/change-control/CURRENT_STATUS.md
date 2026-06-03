# Estado Actual Del Scanner

Ultima actualizacion: 2026-06-03.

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

- `web`: healthy en `http://localhost:3000`.
- `api`: healthy en `http://localhost:8001/api/v1/health`.
- `worker`: healthy.
- `postgres`: healthy.
- `redis`: healthy.
- `minio`: detenido, no bloqueante mientras `storage.backend=filesystem`.

Montajes relevantes:

- `/home/ggm4n/scanner-tooling/docker-data/config` -> `/app/config`.
- `/home/ggm4n/scanner-tooling/docker-data/results` -> `/data/results`.

## Configuracion Relevante

- Docker usa `storage.backend: filesystem`.
- `SCANNER_RESULTS_ROOT=/data/results`.
- `SCANNER_CONFIG_DIR=/app/config`.
- IA/Codex esta desactivada por defecto en Docker.
- MobSF queda como integracion externa/opcional, no embebida en el compose base.

## Planes Activos

- `docs/change-control/active/2026-06-03-msi-binary-observable-fixes.md`

## Pendientes Conocidos

- Retomar fixes MSI/binarios interrumpidos por freeze.
- Confirmar limites de strings binarios y cobertura sobre binarios grandes extraidos desde MSI/CAB.
- Revisar manejo de `capa` y `floss` para MSI contenedor y binarios extraidos.
- Revisar ruido MSI/Wix/DigiCert en observables cleaned.
- Validar que dominios, URLs, endpoints y secretos reales queden visibles en resultados nuevos.

## Reglas Operativas

- No lanzar escaneos salvo instruccion explicita.
- No modificar resultados persistidos manualmente.
- No meter `docker-data/`, `.env.docker`, caches, venvs o binarios descargados al historial Git.
- Para cambios grandes, mantener un plan MD activo y actualizarlo antes de cerrar la sesion.
