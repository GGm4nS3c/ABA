# Runtime Docker WSL-First

Este es el flujo recomendado para operar y desarrollar el scanner. WSL se usa como terminal y filesystem de trabajo; Docker Compose ejecuta la plataforma.

## Requisitos

- WSL2 instalado.
- Docker Desktop con integración habilitada para la distro WSL.
- `docker` y `docker compose` disponibles dentro de WSL.
- Puertos libres: `3000`, `8001`, `5432`, `6379`, `9000`, `9001`.

Verificación rápida:

```bash
docker --version
docker compose version
```

## Instalación En Otra Máquina

```bash
git clone <repo> ~/scanner-tooling
cd ~/scanner-tooling
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
scripts/docker/aba-docker-wsl validate
```

El comando `init` crea:

- `.env.docker`
- `docker-data/results`
- `docker-data/config`

También copia `docker/config/*.local.yaml` hacia `docker-data/config/` si aún no existen.

## Rutas

Dentro de contenedores:

- Resultados: `/data/results`
- Configuración: `/app/config`
- Herramientas del worker: `/opt/scanner/tools/bin`

En WSL host:

- Resultados: `${SCANNER_DOCKER_RESULTS_HOST_ROOT}`
- Configuración: `${SCANNER_DOCKER_CONFIG_HOST_ROOT}`

Los links `abrir en VS Code` usan:

```bash
NEXT_PUBLIC_EDITOR_PATH_MAPPINGS=/data/results=<ruta_wsl_resultados>
NEXT_PUBLIC_WSL_DISTRO_NAME=<distro_wsl>
```

## Operación

```bash
scripts/docker/aba-docker-wsl status
scripts/docker/aba-docker-wsl logs worker
scripts/docker/aba-docker-wsl restart
scripts/docker/aba-docker-wsl down
```

Si cambian archivos de código o frontend:

```bash
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
```

Si cambian variables `NEXT_PUBLIC_*`, reconstruir `web` para que Next.js las embeba en el cliente.

## Notas

- IA/Codex queda desactivada por defecto.
- MobSF no forma parte del compose base; se configura como integración externa si se necesita.
- WSL/systemd queda como modo legacy y no debe usarse para validar el runtime principal.
- No versionar `.env.docker`, `docker-data/results` ni `docker-data/config`.
