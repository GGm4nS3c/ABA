# Fixes MSI/Binarios Y Observables

Estado: active - implementado, pendiente validacion con nuevo escaneo autorizado
Creado: 2026-06-03
Owner: Codex/humano

## Objetivo

Retomar los fixes interrumpidos por freeze para que el flujo Docker analice MSI/CAB y binarios extraidos con mejor cobertura, menos ruido y resultados observables utiles.

## Contexto

Se valido que la plataforma Docker esta operativa para APK, firmware y MSI. El resultado MSI reciente mostro que:

- El MSI se materializa y extrae contenido via 7z/CAB.
- El scanner detecta dominios, URLs y endpoints, pero algunos valores utiles pueden quedar fuera por limites de strings binarios.
- `capa` y `floss` pueden fallar si se ejecutan directamente sobre el MSI contenedor o sobre archivos demasiado grandes.
- `domains_cleaned.jsonl` y `urls_cleaned.jsonl` pueden conservar ruido de Wix/DigiCert si falta limpieza especifica universal.

## Checklist

- [x] Revisar estado actual de `mcp-server/src/scanner_mcp/server.py` para MSI/CAB y binarios extraidos.
- [x] Aumentar cobertura de strings binarios sin hacer infinito el procesamiento.
- [x] Revisar `max_binary_strings_bytes` en defaults y configs Docker.
- [x] Evitar `capa`/`floss` directos sobre MSI contenedor cuando no corresponde.
- [x] Saltar o acotar `floss` en archivos que exceden su limite practico.
- [x] Agregar o validar `capa-rules` si `capa` se mantiene activo para binarios ejecutables.
- [x] Endurecer limpieza universal para ruido MSI/Wix/DigiCert sin ocultar infraestructura operativa.
- [x] Validar por fixture que dominios reales queden en cleaned.
- [x] Validar por fixture que URLs reales queden en cleaned.
- [x] Validar por fixture que endpoints reales queden en cleaned.
- [ ] Validar con nuevo escaneo MSI que secretos reales se detecten si existen y que no se inventen secretos a partir de nombres de campos.
- [x] Reconstruir imagenes Docker necesarias.
- [x] Validar health de Docker.
- [ ] Registrar resultados del nuevo escaneo y mover este plan a `completed/`.

## Validacion Esperada

- `git status --short --branch` antes y despues.
- Tests unitarios relevantes de `mcp-server` y `packages/scanner-core`.
- `docker compose build api worker` si cambia Python/runtime.
- `docker compose up -d api worker`.
- `curl http://localhost:8001/api/v1/health`.
- Escaneo nuevo solo si el usuario lo autoriza explicitamente.

## Riesgos

- Subir demasiado `max_binary_strings_bytes` puede aumentar tiempo de scan.
- Filtrar demasiado puede ocultar dominios cloud con contexto operativo.
- Ejecutar herramientas RE sobre contenedores MSI puede generar falsos errores y `partial_success`.
- Cambios en Docker requieren rebuild; editar WSL no impacta contenedores en caliente.

## Notas

## Cambios Implementados

- Se aumento la cobertura de strings binarios a `max_binary_strings_bytes=33554432` y `max_binary_strings=100000`.
- Se hizo configurable el maximo de strings binarios para evitar el corte duro anterior.
- Se evita ejecutar `capa` y `floss` directamente sobre contenedores MSI; el contenido materializado queda para analisis por strings/observables.
- Se salta `floss` en archivos mayores al limite practico de la herramienta.
- Se agrego soporte de `SCANNER_CAPA_RULES_DIR=/opt/scanner/capa-rules` y descarga de `capa-rules` dentro de la imagen Docker del worker.
- Se endurecio la limpieza universal para ruido MSI/Wix/DigiCert como `wixtoolset.org`, `cacerts.digicert.com`, CRL/OCSP DigiCert, `http://J`, `/127.0.0.1:` y fuentes tipo `Binary.WixUIWixca`.
- Se agrego una prueba unitaria para verificar que el ruido MSI se filtre sin descartar infraestructura operativa.
- Se reconstruyeron `scanner-tooling-api` y `scanner-tooling-worker`, y se recrearon `api` y `worker`.

## Evidencia De Validacion

- `python3 -m py_compile mcp-server/src/scanner_mcp/server.py mcp-server/src/scanner_mcp/config.py packages/scanner-core/src/scanner_core/settings.py packages/scanner-core/src/scanner_core/intelligence_runner.py`
- `PYTHONPATH=packages/scanner-core/src python3 -m unittest discover -s packages/scanner-core/tests -p 'test_intelligence_runner.py'`: 16 tests OK.
- `PYTHONPATH=mcp-server/src:packages/scanner-core/src python3 -m unittest discover -s mcp-server/tests -p 'test_scanner_config.py'`: 7 tests OK.
- `docker compose --env-file .env.docker -f docker-compose.yml config`: OK.
- `docker compose --env-file .env.docker -f docker-compose.yml build api worker`: OK.
- `curl http://localhost:8001/api/v1/health`: OK.
- Worker Docker: `capa`, `floss`, `unblob`, `apkleaks`, `syft`, `grype`, `gitleaks`, `trufflehog`, `jadx`, `apktool`, `payload-dumper-go` y `rabin2` resuelven desde `/opt/scanner/tools/bin`.
- Worker Docker: `capa-rules` contiene 1045 reglas YAML.
- Worker Docker: `secret_scan` carga `33554432` bytes y `100000` strings.

## Pendiente

- Lanzar un nuevo escaneo MSI solo con autorizacion explicita del usuario.
- Comparar `domains_cleaned.jsonl`, `urls_cleaned.jsonl`, `endpoints_cleaned.jsonl` y `secrets.jsonl` del nuevo resultado.
- Si el nuevo resultado confirma el fix, mover este plan a `docs/change-control/completed/`.
