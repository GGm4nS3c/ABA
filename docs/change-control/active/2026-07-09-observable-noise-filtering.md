# Limpieza De Ruido En Observables

Estado: active
Creado: 2026-07-09
Owner: Codex

## Objetivo

Reducir ruido conocido en `domains`, `urls` y `endpoints` usando las funciones existentes de `observable_cleaning` y `observable_source_filtering`, sin cambiar el extractor ni relanzar escaneos.

## Contexto

El resultado `Project_EntelTV/Firmware_Results/entel_diw252v-ota-14.0.0.14-usersigned` conserva en `*_cleaned.jsonl` referencias de CA públicas, documentación, scopes OAuth, placeholders y pseudo-dominios de SDK/binarios. Los `raw` deben mantenerse intactos como evidencia.

## Alcance

- Actualizar defaults versionados del scanner.
- Actualizar configuración Docker local montada.
- Regenerar solo `domains_cleaned.jsonl`, `urls_cleaned.jsonl` y `endpoints_cleaned.jsonl` desde raw existentes.
- No ejecutar nuevos escaneos ni herramientas de análisis.

## Checklist

- [x] Crear plan activo.
- [x] Agregar reglas de limpieza para CA/documentación/placeholders.
- [x] Activar `observable_source_filtering` explícito en config Docker local.
- [x] Regenerar cleaned desde raw del resultado actual.
- [x] Validar que señales operativas siguen visibles.
- [x] Rebuild/recreate de `worker` cuando no haya jobs activos, para que corridas futuras usen el cambio de precedencia en código.
- [x] Agregar segunda pasada YAML para ruido APK/React Native/Ads SDK detectado en `Android_Movil_3.8.8_signed`.
- [x] Implementar filtrado dinámico de presentación para resultados ya existentes sin reescribir raw/report en disco.
- [ ] Registrar cierre en changelog/current status si aplica.

## Archivos O Subsistemas Esperados

- `packages/scanner-core/src/scanner_core/settings.py`
- `config/platform.example.yaml`
- `docker/config/platform.local.yaml`
- `docker-data/config/platform.local.yaml`
- `docker-data/results/.../script-results/observables/raw/*_cleaned.jsonl`

## Validacion

- Validar YAML/config por carga.
- Contar antes/despues en cleaned.
- Confirmar que `api.entel.opentv.com`, `ent3px63.anycast.nagra.com`, SOTA y Google APIs operativos se conservan.
- Confirmar que CRL/cacerts, scopes OAuth, issue tracker y placeholders se filtran.

## Evidencia 2026-07-09

- Sintaxis Python validada con `python -m py_compile` para `settings.py` e `intelligence_runner.py`.
- Pruebas enfocadas validadas con `PYTHONPATH=packages/scanner-core/src python -m pytest packages/scanner-core/tests/test_intelligence_runner.py -q`: `16 passed`.
- YAML cargado correctamente para `config/platform.example.yaml`, `docker/config/platform.local.yaml` y `docker-data/config/platform.local.yaml`.
- Resultado regenerado sin relanzar herramientas: `domains_cleaned=36`, `urls_cleaned=42`, `endpoints_cleaned=17`.
- `report.json` y `analysis.json` sincronizados con `observable_cleaning_summary` actualizado.
- Ruido validado como ausente en cleaned: CRL/OCSP de CA públicas, `issuetracker.google.com`, `developer.apple.com`, `schemas.microsoft.com`, `aomedia.org`, `xiph.org`, placeholders y rutas como `/Please`, `topics/topic-name`, `clockevents/arm/arch_timer`.
- Señales validadas como presentes: `api.entel.opentv.com`, `cdn.entel.opentv.com`, `imageservice.entel.opentv.com`, `ent3px63.anycast.nagra.com`, SOTA preprod/prod y Google APIs de provisioning/configuración.
- Inicialmente no se recreó `worker` porque había un job APK en estado `running` y otro en cola.
- 2026-07-10: `worker` reconstruido y recreado sin jobs activos; servicios Docker quedaron healthy.
- 2026-07-10: se ampliaron reglas YAML en `config/platform.example.yaml`, `docker/config/platform.local.yaml` y `docker-data/config/platform.local.yaml` para filtrar placeholders/dev URLs (`http://%s`, `https://%s/%s/%s`, `default.url`, `filesystem.local`), referencias de documentación/issues, scopes OAuth, SDKs de ads (`doubleclick`, `imasdk`, `googlesyndication`, `googleadservices`) y pseudo-paquetes/root/jailbreak (`cydia.app`, `fakecarrier.app`, `com.*` puntuales).
- 2026-07-10: simulación contra `Project_EntelTV/APK_Results/Android_Movil_3.8.8_signed/report.json` sin reescaneo: `domains` 70 -> 12, `urls` 98 -> 8, `endpoints` 15 -> 3. Se conservaron Firebase/Remote Config, Firebase App/Storage, Bitmovin analytics/licensing y telemetría Google; se filtraron docs, plantillas, Ads SDK y OAuth scopes.
- 2026-07-10: `docker compose --env-file .env.docker config` y carga YAML de los tres archivos pasaron correctamente.
- 2026-07-10: se añadió `presentation_filters=true` en API/UI para aplicar la limpieza vigente a `report`, `analysis` y vistas paginadas `cleaned`/IA sin tocar `raw`. Esto permite agregar un dominio/ruta en Settings y ocultarlo en resultados antiguos al refrescar la UI; futuras corridas siguen persistiendo el cambio vía YAML.
- 2026-07-10: pruebas enfocadas pasaron con `mcp-server/.venv/bin/python`: `test_presentation_filters_hide_configured_observables_without_rewriting_raw` y `test_observable_bucket_reads_paginated_jsonl`. `npx tsc --noEmit` en `apps/scanner-web` pasó.
- 2026-07-10: API y web reconstruidos/recreados en Docker; `api` y `web` quedaron `healthy`, `GET /api/v1/health` respondió OK y la web en `http://localhost:3443` cargó correctamente.
- 2026-07-10: validación real contra job `960fb802-983e-4007-90e8-8ab510371350`: sin filtros de presentación `domains=70`, `urls=98`, `endpoints=15`; con `presentation_filters=true` `domains=12`, `urls=8`, `endpoints=3`. La vista `raw` de dominios mantiene `total=70`, mientras `cleaned` queda en `total=12`.
- 2026-07-10: se reejecutaron pruebas enfocadas tras rebuild: `test_presentation_filters_hide_configured_observables_without_rewriting_raw` y `test_observable_bucket_reads_paginated_jsonl` pasaron. `python -m py_compile` para `main.py` y `test_api.py` pasó.
- 2026-07-11: se hizo una segunda depuración de ruido visible. Se añadieron filtros universales para Google Measurement/Analytics, Crashlytics/Firebase SDK genérico con placeholders, CT logs de `gstatic` y scopes OAuth en dominios compactos. También se corrigieron conteos de UI para que usen totales filtrados dinámicamente.
- 2026-07-11: validación Docker contra job `960fb802-983e-4007-90e8-8ab510371350`: `report?presentation_filters=true` queda en `domains=4`, `urls=3`, `endpoints=0`; la vista detalle `domains cleaned` también queda en `total=4`, `urls cleaned` en `total=3` y `endpoints cleaned` en `total=0`.
- 2026-07-11: los valores que permanecen visibles son `entelprod-nagra3ss.firebaseapp.com`, `entelprod-nagra3ss.firebasestorage.app`, `analytics-ingress-global.bitmovin.com`, `licensing.bitmovin.com` y URLs Bitmovin. Se considera Bitmovin operativo del player/licensing, no documentación genérica; queda como decisión pendiente si se quiere ocultar por política de presentación.
- 2026-07-11: se sincronizaron reglas en `config/platform.example.yaml`, `docker/config/platform.local.yaml` y `docker-data/config/platform.local.yaml`; `api` y `worker` fueron reiniciados y quedaron `healthy`.

## Riesgos

- Un filtro demasiado amplio puede ocultar infraestructura real. Mitigación: no filtrar dominios cloud globales y respetar `operational_correlation`.

## Notas De Cierre

Pendiente registrar cierre en changelog/current status si se decide cerrar el plan.
