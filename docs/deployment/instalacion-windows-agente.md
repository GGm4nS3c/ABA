# Manual De Instalación Y Operación En Windows (para Claude/Codex)

Runbook para que un agente de IA (Claude Code o Codex) instale ABA Scanner en una
máquina Windows y lo deje operable por el usuario. El runtime es Docker Compose
ejecutado **dentro de WSL2**; Windows solo aporta WSL2 y Docker Desktop.

Reparte responsabilidades en tres bloques:

- **Sección 1**: lo que el **usuario** instala una vez en Windows (no lo hace el agente).
- **Sección 2**: lo que el **agente** ejecuta dentro de WSL para instalar el programa.
- **Sección 4**: cómo el **usuario** opera el scanner ya instalado.

---

## 0. Arquitectura mínima que instalas

```text
Windows  ──►  WSL2 (Ubuntu)  ──►  Docker Compose  ──►  7 contenedores
                                                        web  :3443
                                                        api  :8001
                                                        worker
                                                        postgres :5432
                                                        redis    :6379
                                                        minio    :9000/:9001
                                                        mobsf    :8000
```

El código se **copia dentro de las imágenes** durante el build: no está montado en
caliente. Cambiar código = reconstruir imagen y recrear el servicio.

---

## 1. Requisitos en Windows (los instala el usuario, una sola vez)

El agente **no puede** instalar estos componentes de Windows por sí mismo (requieren
GUI, reinicios y privilegios de administrador). El usuario los deja listos antes.

### 1.1 Sistema
- Windows 10 (22H2+) o Windows 11, 64-bit.
- Virtualización habilitada en BIOS/UEFI (necesaria para WSL2).
- ~15–20 GB libres de disco (la imagen del `worker` trae herramientas pesadas).
- 8 GB RAM mínimo; 16 GB recomendado.

### 1.2 WSL2 + distro Linux
En PowerShell **como administrador**:
```powershell
wsl --install -d Ubuntu
wsl --set-default-version 2
```
Reiniciar si lo pide. Verificar:
```powershell
wsl -l -v   # la distro debe figurar con VERSION 2
```

### 1.3 Docker Desktop + integración WSL — **paso crítico**
- Instalar **Docker Desktop for Windows**.
- Abrir Docker Desktop → **Settings → General**: activar *Use the WSL 2 based engine*.
- **Settings → Resources → WSL Integration**: activar la integración para tu distro
  (p. ej. `Ubuntu`) y aplicar.

> Sin este paso, `docker` **no existe dentro de WSL** (solo `docker.exe`), y el
> instalador `aba-docker-wsl` falla porque usa `docker compose` nativo de Linux.
> Este es el error de instalación más común.

### 1.4 Agente de IA dentro de WSL
Instalar y autenticar **uno** de los dos, ejecutándolo **desde la terminal WSL**
(no desde PowerShell):
- **Claude Code**: CLI de Anthropic.
- **Codex**: CLI de OpenAI.

`git` suele venir en Ubuntu; si no: `sudo apt-get update && sudo apt-get install -y git curl`.

### 1.5 Puertos que deben estar libres
`3443`, `8000`, `8001`, `1337`, `5432`, `6379`, `9000`, `9001`.

### 1.6 Verificación de requisitos (dentro de WSL)
```bash
docker --version          # debe responder (no "command not found")
docker compose version
git --version
```
Si `docker` no responde dentro de WSL → volver a 1.3.

---

## 2. Instalación del programa (la ejecuta el agente dentro de WSL)

Todos los comandos corren en la terminal **WSL**, no en PowerShell.

```bash
# 1) Clonar el repositorio (público, no requiere credenciales para clonar)
git clone https://github.com/GGm4nS3c/ABA.git ~/scanner-tooling
cd ~/scanner-tooling

# 2) Generar entorno local + carpetas de datos (crea .env.docker, docker-data/*)
scripts/docker/aba-docker-wsl init

# 3) Construir imágenes api, worker y web (tarda: descarga herramientas del worker)
scripts/docker/aba-docker-wsl build

# 4) Levantar los 7 servicios
scripts/docker/aba-docker-wsl up

# 5) Validar salud, imports y herramientas del worker
scripts/docker/aba-docker-wsl validate
```

Qué produce cada paso:
- `init` → escribe `.env.docker` (con rutas WSL absolutas y detección de distro),
  crea `docker-data/results` y `docker-data/config`, y copia
  `docker/config/*.local.yaml` a `docker-data/config/` si no existen.
- `build` → construye `api`, `worker`, `web` desde `docker/Dockerfile` y `docker/web.Dockerfile`.
- `up` → arranca `postgres redis minio mobsf api worker web`.
- `validate` → chequea `docker compose config`, `GET /api/v1/health`, la UI, la red
  interna a MobSF y presencia de herramientas (`jadx`, `apktool`, `gitleaks`,
  `trufflehog`, `syft`, `grype`, `rabin2`, etc.).

**Criterio de éxito**: `validate` termina sin error y responden:
- UI: `http://localhost:3443`
- API: `http://localhost:8001/api/v1/health`
- MobSF: `http://localhost:8000`

---

## 3. Post-instalación opcional: API key de MobSF

Solo si se van a escanear **APK con MobSF**. MobSF no fija su API key por variable
en todas las versiones de la imagen, así que se copia a mano una vez:

```bash
# Con el stack arriba, obtener la key (UI en :8000 login mobsf/mobsf, o desde logs):
scripts/docker/aba-docker-wsl logs mobsf   # buscar "REST API Key"
```
Copiar el valor en `MOBSF_API_KEY=` dentro de `~/scanner-tooling/.env.docker` y recrear:
```bash
scripts/docker/aba-docker-wsl restart
```

---

## 4. Operación por el usuario (programa ya instalado)

### 4.1 Consola web (recomendado para el usuario)
Abrir `http://localhost:3443` → crear proyecto → subir artefacto (APK, firmware,
MSI, MSIX/AppX, ELF) → ver resultados, observables y reporte. No requiere terminal.

### 4.2 CLI (subida directa por API)
```bash
cd ~/scanner-tooling
scripts/docker/aba-docker-wsl scan apk    ./app.apk        --project Demo --external-tools
scripts/docker/aba-docker-wsl scan firmware ./fw.zip       --project Router --auto-embedded
scripts/docker/aba-docker-wsl scan msix   ./app.msix       --project MSIX-Demo
```
Tipos: `apk | firmware | msi | msix | appx | msixbundle | appxbundle | elf`.
Opciones: `--external-tools` / `--no-external-tools`, `--intelligence`,
`--auto-embedded`, `--context "texto"`.

### 4.3 Operar desde un agente (MCP `scanner-docker`)
Con el stack arriba, registrar el MCP portable (llama a la API Docker, no ejecuta
binarios locales):
```bash
# Codex
codex mcp add scanner-docker -- "$PWD/bin/start-scanner-docker-mcp"
# Claude Code
claude mcp add scanner-docker -- "$PWD/bin/start-scanner-docker-mcp"
```
Reiniciar la sesión del agente. Herramientas MCP: `docker_healthcheck`,
`list_projects`, `create_project`, `submit_scan`, `job_status`, `job_events`,
`cancel_job`, `get_report`, `get_analysis`, `get_observables`, etc.

### 4.4 Comandos de ciclo de vida
```bash
scripts/docker/aba-docker-wsl status        # estado de contenedores
scripts/docker/aba-docker-wsl logs worker   # seguir logs de un servicio
scripts/docker/aba-docker-wsl restart       # recrear api/worker/web con imagen actual
scripts/docker/aba-docker-wsl down          # detener el stack
```
Tras cambiar código o variables `NEXT_PUBLIC_*`: `build` y luego `up`.

---

## 5. Prompt técnico listo para pegar al agente

Copiar y pegar en Claude Code / Codex, **ejecutándolo desde la terminal WSL** y
ajustando `<...>`. Ver también la Sección 6 (versión resumida).

```text
ROL: Ingeniero DevOps operando en una terminal WSL2 (Ubuntu) sobre Windows.

OBJETIVO: Instalar y dejar operable la plataforma ABA Scanner mediante Docker
Compose, sin lanzar ningún escaneo.

PRECONDICIONES (verifícalas y detente reportando si alguna falla):
- `docker --version`, `docker compose version` y `git --version` responden dentro de WSL.
- Si `docker` no existe en WSL: para y pide activar Docker Desktop → Settings →
  Resources → WSL Integration para esta distro. No intentes usar `docker.exe`.
- Puertos libres: 3443, 8000, 8001, 1337, 5432, 6379, 9000, 9001.

PASOS (ejecútalos en orden; si un paso falla, detente y muestra el error):
1. git clone https://github.com/GGm4nS3c/ABA.git ~/scanner-tooling && cd ~/scanner-tooling
2. scripts/docker/aba-docker-wsl init
3. scripts/docker/aba-docker-wsl build
4. scripts/docker/aba-docker-wsl up
5. scripts/docker/aba-docker-wsl validate

CRITERIO DE ACEPTACIÓN:
- `validate` termina con código 0.
- curl http://localhost:8001/api/v1/health responde OK.
- http://localhost:3443 carga.
- http://localhost:8000 (MobSF) responde.

RESTRICCIONES:
- NO ejecutes ningún escaneo ni subas artefactos (nada de `scan`, `submit_scan`).
- NO edites resultados persistidos ni `docker-data/`.
- NO hagas commit ni push salvo que yo lo pida.
- Al terminar, imprime: rutas de resultados/config del `.env.docker`, estado de
  `status`, y las 3 URLs de acceso.

OPCIONAL (solo si te lo pido): configurar MOBSF_API_KEY en .env.docker (obtenida de
`aba-docker-wsl logs mobsf`) y hacer `restart` para habilitar MobSF en jobs APK.
```

---

## 6. Prompt corto (una sola línea)

```text
Instala ABA Scanner en esta WSL sin escanear nada: clona
https://github.com/GGm4nS3c/ABA.git en ~/scanner-tooling y ejecuta, en orden,
scripts/docker/aba-docker-wsl init, build, up y validate. Antes verifica que
`docker` y `docker compose` funcionan dentro de WSL (si no, dime que active la
integración WSL de Docker Desktop). Al final dame las URLs de web (3443), API
(8001) y MobSF (8000) y el estado de los contenedores. No lances escaneos ni hagas
commits.
```

---

## 7. Troubleshooting rápido

| Síntoma | Causa probable | Acción |
|---|---|---|
| `docker: command not found` en WSL | Integración WSL de Docker Desktop desactivada | Activarla en Settings → Resources → WSL Integration |
| `Missing .env.docker` | No se corrió `init` | `scripts/docker/aba-docker-wsl init` |
| Puerto en uso al hacer `up` | Otro proceso ocupa 3443/8001/8000/… | Liberar el puerto o ajustar `WEB_PORT` en `.env.docker` |
| Jobs APK sin MobSF | `MOBSF_API_KEY` vacío | Sección 3 |
| Cambié código y no se refleja | El código va dentro de la imagen | `build` + `up` (no está hot-mounted) |
| `validate` falla en una tool | Build incompleto del worker | Reintentar `build`; revisar `logs worker` |
