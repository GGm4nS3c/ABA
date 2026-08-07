# Fix: atasco post-persist en APK grande

Estado: implemented_pending_e2e
Creado: 2026-07-10
Owner: Codex

## Objetivo

Evitar que escaneos APK grandes queden ejecutando CPU durante mucho tiempo sin eventos después de `gitleaks`, especialmente en aplicaciones React Native con `index.android.bundle` y miles de archivos smali.

El éxito esperado:

- El lane APK no ejecuta por defecto un segundo escaneo exhaustivo post-persist sobre JADX/APKTool.
- Los observables raw se generan desde los hallazgos ya calculados por el lane APK.
- Las fases Python pesadas post-persist emiten eventos de inicio y fin cuando sí se ejecutan.
- Firmware/MSI/binarios conservan el rescan post-persist salvo configuración explícita.

## Contexto

El job `16d686f5-f695-47a9-84d5-7f8bd1477607` quedó sin eventos desde `gitleaks finalizado`, pero el worker seguía consumiendo CPU. El resultado persistido tenía `report.json`, `analysis.json` y `persisted-path-map.json`, pero faltaban `script-results/observables/raw`, `observable_summary`, `secret_scan_summary` y `materialization_coverage`.

La revisión mostró que el lane entró en `_rewrite_persisted_analysis_paths()`, que además de reescribir rutas ejecuta materialización y `_run_exhaustive_secret_scan()` sobre el árbol persistido. Para APK, esto duplica trabajo ya realizado por regex, apkleaks, gitleaks, trufflehog, MobSF y reglas Android.

## Alcance

- Agregar configuración para controlar qué tipos de artefacto ejecutan rescan post-persist.
- Excluir `apk` del rescan post-persist por defecto.
- Mantener generación de raw JSONL, inventario y resumen de observables para APK.
- Emitir eventos de fases internas post-persist desde el wrapper legacy.
- No relanzar escaneos durante este cambio.

## Checklist

- [x] Agregar configuración portable en defaults y YAML.
- [x] Separar enriquecimiento post-persist liviano de rescan exhaustivo.
- [x] Excluir APK por defecto del rescan exhaustivo post-persist.
- [x] Añadir eventos para materialización, rescan de secretos y observables.
- [x] Agregar/actualizar pruebas unitarias.
- [x] Validar Python/TypeScript si aplica.
- [x] Reconstruir servicios Docker afectados si el usuario lo requiere.
- [ ] Actualizar notas de cierre con evidencia real.

## Archivos O Subsistemas Esperados

- `packages/scanner-core/src/scanner_core/settings.py`
- `packages/scanner-core/src/scanner_core/legacy.py`
- `mcp-server/src/scanner_mcp/server.py`
- `config/platform.example.yaml`
- `docker/config/platform.local.yaml`
- `mcp-server/tests/`

## Validacion

- `python -m py_compile ...`
- Tests unitarios relevantes de `mcp-server`.
- Verificar que `docker compose config` no falle si se toca config Docker.
- No ejecutar escaneos nuevos salvo autorización explícita.

## Riesgos

- Si se omite demasiado para APK, podrían bajar hallazgos que solo aparecían en el segundo rescan. Mitigación: el lane APK ya ejecuta regex sobre roots priorizados, gitleaks, trufflehog, apkleaks y MobSF opcional; el rescan solo duplicaba esa cobertura de forma costosa.
- Firmware/MSI no deben perder cobertura. Mitigación: mantenerlos habilitados por default en `post_persist_rescan_artifact_types`.

## Notas De Cierre

Implementado el 2026-07-10:

- `secret_scan.post_persist_rescan_artifact_types` excluye `apk` por defecto.
- `materialization.post_persist_artifact_types` excluye `apk` por defecto.
- `_rewrite_persisted_analysis_paths()` mantiene salida raw/summary de observables para APK sin llamar materialización ni rescan exhaustivo.
- Firmware/MSI/binario conservan rescan post-persist por configuración.
- `instrument_legacy_tools()` emite eventos alrededor de post-procesamiento persistido, materialización, rescan de secretos y persistencia de observables raw.

Validaciones realizadas:

- `python -m py_compile packages/scanner-core/src/scanner_core/legacy.py packages/scanner-core/src/scanner_core/settings.py mcp-server/src/scanner_mcp/server.py`
- `PYTHONPATH=mcp-server/src:packages/scanner-core/src python -m unittest mcp-server.tests.test_server_artifacts`
- `docker compose --env-file .env.docker config`
- `docker compose --env-file .env.docker build worker && docker compose --env-file .env.docker up -d worker`
- Worker Docker validado con `apk_materialization=False`, `apk_secret_rescan=False`, `firmware_secret_rescan=True`.

Pendiente:

- Prueba end-to-end con APK solo si el usuario autoriza lanzar un nuevo escaneo.
