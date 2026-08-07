# Arquitectura General

El scanner tiene una plataforma web, un core compartido y un adaptador MCP. El runtime principal es Docker Compose ejecutado desde WSL; WSL/systemd se conserva como modo legacy.

## Capas

- `scanner-web`: UI Next.js para proyectos, jobs, resultados y settings.
- `scanner-api`: FastAPI para REST y WebSocket.
- `scanner-worker`: Celery worker para jobs largos.
- `scanner-core`: orquestación, settings, storage, jobs, eventos, payloads e integración Codex.
- `scanner_mcp`: runtime legado de análisis estático y adaptador MCP.
- `rules`: reglas deterministas, especialmente Android/OWASP/MASVS.

## Separación Importante

- Scripts deterministas: Python, YAML y herramientas CLI.
- IA/Codex: revisión semántica opcional, síntesis y reconstrucción de requests.
- MCP: interfaz secundaria para exponer tools del scanner a Codex.
- Resultados: siempre fuera del repo, bajo `SCANNER_RESULTS_ROOT`.

## Runtime Actual

```text
browser -> scanner-web -> scanner-api -> redis/celery -> scanner-worker -> scanner-core -> scanner_mcp/tools
```

El worker materializa el artefacto, clasifica lane, ejecuta análisis determinista, persiste artefactos, y solo si está habilitado ejecuta IA/Codex.

Las lanes públicas actuales cubren APK, firmware, ELF/binarios, MSI y paquetes Windows MSIX/AppX. MSIX/AppX se inspecciona como contenedor ZIP firmado: no se instala ni se ejecuta.

## Docker

El compose portable levanta:

- `web`: Next.js en producción.
- `api`: FastAPI en `:8001`.
- `worker`: Celery con herramientas pesadas instaladas en la imagen.
- `postgres`: base de datos de plataforma.
- `redis`: broker Celery y estado.
- `minio`: storage S3-compatible disponible, aunque el default actual usa filesystem.
- `mobsf`: backend MobSF para analisis estatico APK.

Docker incluye MobSF como servicio separado y no activa IA/Codex salvo configuración explícita.
