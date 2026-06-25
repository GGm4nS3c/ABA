# Contrato De Configuración

## Archivos

- `config/scanner.example.yaml`: resultados y extensiones soportadas.
- `config/platform.example.yaml`: API, worker, storage, inteligencia, firmware y tools.
- `config/mobsf.example.yaml`: integración MobSF.
- `docker/config/*.local.yaml`: configuración embebida para la imagen Docker.
- `*.local.yaml`: configuración local, no exportable.

## Variables Portables

- `SCANNER_REPO_ROOT`: raíz del repo.
- `SCANNER_RESULTS_ROOT`: raíz externa de resultados.
- `SCANNER_CONFIG_DIR`: directorio de configuración.
- `SCANNER_TOOLS_DIR`: binarios externos.
- `SCANNER_PYTHON`: Python runtime.
- `SCANNER_DOCKER_RESULTS_HOST_ROOT`: ruta WSL montada como `/data/results`.
- `SCANNER_DOCKER_CONFIG_HOST_ROOT`: ruta WSL montada como `/app/config`.
- `NEXT_PUBLIC_EDITOR_PATH_MAPPINGS`: traducción de rutas internas para VS Code.
- `NEXT_PUBLIC_WSL_DISTRO_NAME`: distro usada para links `\\wsl.localhost\<distro>\...`.
- `MOBSF_API_KEY`: API key local de MobSF para que `api` y `worker` consulten `http://mobsf:8000`.

Los YAML aceptan `${SCANNER_REPO_ROOT}`, `${SCANNER_RESULTS_ROOT}` y `${SCANNER_TOOLS_DIR}`. Si no están definidos, el loader usa defaults locales seguros.

## Reglas

- No hardcodear rutas del repo en nuevos scripts o configs.
- No versionar `config/*.local.yaml`.
- No guardar resultados bajo `scanner-tooling/`.
- Mantener `docker/config/*.local.yaml` explícito para que Docker arranque sin depender de la configuración WSL.
- No guardar credenciales reales en `.env.docker.example` ni en configs versionables.

## Logs De Herramientas

`tool_logs` controla lo que se emite a la UI como consola operativa del job:

- `enabled`: activa eventos `tool.output`.
- `safe_stdout_lines`: máximo de líneas por stream para herramientas normales.
- `noisy_stdout_lines`: máximo de líneas para herramientas ruidosas o sensibles como `strings`, `readelf`, `objdump`, `rabin2`, `gitleaks` y `trufflehog`.
- `max_line_chars`: truncado máximo por línea visible.
- `redact_sensitive`: redacta tokens, API keys, `Authorization`, secretos largos y bloques PEM antes de persistir el evento.

La evidencia completa debe quedar en artefactos persistidos cuando la herramienta la genere; la UI solo muestra una muestra acotada tipo `tail -f`.

## Docker

Defaults del runtime Docker:

- `SCANNER_REPO_ROOT=/app`
- `SCANNER_RESULTS_ROOT=/data/results`
- `SCANNER_CONFIG_DIR=/app/config`
- `SCANNER_TOOLS_DIR=/opt/scanner/tools/bin`
- `SCANNER_DOCKER_RESULTS_HOST_ROOT=<repo>/docker-data/results`
- `SCANNER_DOCKER_CONFIG_HOST_ROOT=<repo>/docker-data/config`
- `NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=/data/results=<repo>/docker-data/results`
- `intelligence.enabled=false`
- MobSF integrado en compose; requiere API key valida para figurar disponible.

`scripts/docker/aba-docker-wsl init` genera `.env.docker` con rutas absolutas de la máquina actual y copia la configuración base desde `docker/config/` hacia `docker-data/config/`.

La configuración Docker se monta como bind mount en `/app/config`, por lo que los cambios realizados desde Settings persisten entre recreaciones de contenedores.
