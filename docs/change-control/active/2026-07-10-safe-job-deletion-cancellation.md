# Borrado Seguro De Jobs Y Proyectos

Estado: active
Creado: 2026-07-10
Owner: Codex

## Objetivo

Evitar que un job o proyecto se elimine mientras Celery mantiene tareas activas o reservadas. El borrado debe cancelar/revocar primero y solo permitir la eliminacion cuando el job ya esta en estado terminal.

## Contexto

Se elimino un analisis desde la UI sin cancelarlo antes. El registro desaparecio de la API, pero Celery mantuvo una tarea activa durante horas, bloqueando el worker y dejando jobs nuevos en cola.

## Alcance

- Cancelar/revocar tareas Celery cuando se intenta borrar un job/proyecto activo.
- Bloquear el borrado con `409` hasta que el job quede cancelado/terminal.
- Evitar stacktraces en worker cuando llegue una tarea vieja cuyo job ya no existe.
- Mejorar el mensaje visible en frontend cuando el backend bloquea el borrado.

## Checklist

- [x] Revocar y terminar la tarea huerfana activa en Docker.
- [x] Confirmar que el worker queda sin tareas `active/reserved/scheduled`.
- [x] Agregar proteccion en `DELETE /api/v1/jobs/{job_id}`.
- [x] Agregar proteccion en `DELETE /api/v1/projects/{project_id}`.
- [x] Centralizar logica de cancelacion/revoke en API.
- [x] Worker descarta `job_not_found` sin lanzar excepcion.
- [x] Frontend muestra el mensaje real de bloqueo/cancelacion.
- [x] Ejecutar pruebas backend/frontend.
- [x] Rebuild/recreate de `api`, `worker` y `web` para aplicar en Docker.

## Validacion Esperada

- Un job `running`, `queued` o `cancelling` no se elimina directamente.
- El primer intento de eliminar un job activo solicita cancelacion y responde `409`.
- Un segundo intento, con el job ya `cancelled`, elimina resultados, upload y logs.
- Un proyecto con jobs activos no se elimina directamente; primero cancela esos jobs y responde `409`.
- Si Celery recibe una tarea antigua de un job eliminado, retorna `job_not_found` sin stacktrace.

## Riesgos

- La revocacion Celery es asincronica. Por eso se bloquea el borrado en el primer intento y se exige una segunda accion cuando el job ya quedo cancelado.
- Los cambios de codigo requieren rebuild de imagenes Docker porque el codigo no esta hot-mounted.

## Evidencia 2026-07-10

- Se revoco la tarea huerfana `818692da-d696-4843-94a7-42b4ad14db6d` mediante `celery_app.control.revoke(... terminate=True, signal="SIGTERM")`.
- `celery inspect active reserved scheduled`: `empty`.
- `python -m py_compile` OK para API y worker.
- `python -m unittest discover -s apps/scanner-api/tests -p "test_api.py"` ejecutado dentro del contenedor API con codigo montado: `Ran 19 tests ... OK`.
- `npx tsc --noEmit` en `apps/scanner-web`: OK.
- `docker compose build api worker web && docker compose up -d api worker web`: OK.
- Health final: `api`, `web`, `worker`, `postgres`, `redis` y `mobsf` healthy; jobs API vacia.
