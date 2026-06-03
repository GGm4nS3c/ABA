# Fixes MSI/Binarios Y Observables

Estado: active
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

- [ ] Revisar estado actual de `mcp-server/src/scanner_mcp/server.py` para MSI/CAB y binarios extraidos.
- [ ] Aumentar cobertura de strings binarios sin hacer infinito el procesamiento.
- [ ] Revisar `max_binary_strings_bytes` en defaults y configs Docker.
- [ ] Evitar `capa`/`floss` directos sobre MSI contenedor cuando no corresponde.
- [ ] Saltar o acotar `floss` en archivos que exceden su limite practico.
- [ ] Agregar o validar `capa-rules` si `capa` se mantiene activo para binarios ejecutables.
- [ ] Endurecer limpieza universal para ruido MSI/Wix/DigiCert sin ocultar infraestructura operativa.
- [ ] Validar que dominios reales queden en cleaned.
- [ ] Validar que URLs reales queden en cleaned.
- [ ] Validar que endpoints reales queden en cleaned.
- [ ] Validar que secretos reales se detecten si existen y que no se inventen secretos a partir de nombres de campos.
- [ ] Reconstruir imagenes Docker necesarias.
- [ ] Validar health de Docker.
- [ ] Registrar resultados y mover este plan a `completed/`.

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

Este plan no implementa los fixes. Solo deja la trazabilidad para retomarlos en la siguiente fase.
