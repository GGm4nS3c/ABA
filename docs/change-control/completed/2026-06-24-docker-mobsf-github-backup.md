# Integracion MobSF En Docker Y Respaldo GitHub

Estado: completed
Creado: 2026-06-24
Owner: Codex/humano

## Objetivo

Integrar MobSF como servicio siempre activo del runtime Docker Compose, actualizar documentacion operacional y preparar el respaldo del repo en un remoto GitHub existente sin subir muestras ni resultados.

## Decisiones

- MobSF corre como contenedor separado dentro del mismo `docker-compose.yml`.
- MobSF queda expuesto en `http://localhost:8000` y en red interna como `http://mobsf:8000`.
- La API key no se versiona; se configura por `MOBSF_API_KEY`, Settings o config local ignorada.
- `APKs/`, firmwares, MSI, resultados y dumps quedan fuera de Git.
- El push a GitHub queda pendiente hasta que el usuario entregue la URL del remoto existente.

## Checklist

- [x] Revisar estado Git, Docker, plan Docker y config MobSF.
- [x] Agregar servicio `mobsf` al compose base.
- [x] Activar MobSF como herramienta externa en config Docker versionada.
- [x] Ajustar config MobSF versionada para usar `http://mobsf:8000`.
- [x] Parametrizar credenciales/API key en `.env.docker.example`.
- [x] Actualizar script Docker WSL para levantar y validar MobSF.
- [x] Excluir muestras y artefactos pesados en `.gitignore`.
- [x] Ajustar config local montada `docker-data/config/mobsf.local.yaml`.
- [x] Actualizar documentacion Docker y estado actual.
- [x] Validar `docker compose config`.
- [x] Levantar/recrear stack con MobSF integrado.
- [x] Validar API, web y MobSF.
- [x] Validar alcance desde `worker` a `http://mobsf:8000`.
- [x] Crear commit local.
- [x] Agregar remote GitHub existente.
- [x] Push de `main` al remoto.

## Validacion Esperada

- `docker compose --env-file .env.docker config -q`.
- `docker compose --env-file .env.docker up -d`.
- `curl http://localhost:8001/api/v1/health`.
- `curl http://localhost:3000`.
- `curl http://localhost:8000/api_docs`.
- `docker compose --env-file .env.docker exec -T worker python -c '...'` contra `http://mobsf:8000/api_docs`.
- `git status --short --branch` sin muestras listas para commit.

## Riesgos

- Si el contenedor MobSF genera o cambia su API key, el usuario debe actualizar `MOBSF_API_KEY` o Settings.
- Si existe un contenedor MobSF externo usando puerto `8000`, hay que detenerlo antes de levantar el compose integrado.
- MobSF aumenta consumo de disco, memoria y tiempo de arranque.

## Evidencia De Validacion

- `docker compose --env-file .env.docker config -q`: OK.
- Se removio un contenedor MobSF externo que ocupaba `8000/1337`.
- Primer intento con volumen persistente en `/home/mobsf/.MobSF` fallo por permisos de la imagen MobSF; se removio ese volumen del compose para priorizar arranque reproducible.
- `docker compose --env-file .env.docker up -d`: OK.
- `scanner-mobsf`: healthy.
- `curl http://localhost:8001/api/v1/health`: OK.
- `curl http://localhost:3000`: OK.
- `curl http://localhost:8000/api_docs`: responde redirect/OK de disponibilidad.
- `docker compose --env-file .env.docker exec -T worker python ... http://mobsf:8000/api_docs`: `mobsf-network-ok`.
- `scripts/docker/aba-docker-wsl validate`: OK, incluye herramientas del worker y conectividad MobSF.
- `GET /api/v1/runtime/overview`: MobSF `enabled=true`, `available=true`, `status_text=Disponible para jobs APK.`
- Commit local creado: `1ba1079` (`feat: integrate mobsf into docker stack`).
- Remote configurado: `https://github.com/GGm4nS3c/ABA.git`.
- Push de `main` confirmado por el usuario.
