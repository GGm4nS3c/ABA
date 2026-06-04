# Changelog Local

Este changelog resume cambios locales importantes. No reemplaza `git log`; agrega contexto humano para retomar trabajo.

## 2026-06-03

- Se inicializo Git local sin remoto.
- Se creo baseline recuperado en `b50117a`.
- Se excluyeron del baseline resultados, configs locales, caches, venvs y binarios legacy descargados.
- Se instalo la estructura `docs/change-control/`.
- Se documento Docker WSL como runtime principal y MinIO como no bloqueante con `storage.backend=filesystem`.
- Se creo plan activo para retomar fixes MSI/binarios.
- Se implementaron fixes MSI/binarios: mayor cobertura de strings, omision de `capa`/`floss` directo sobre MSI, limite practico para `floss`, instalacion de `capa-rules` en worker Docker y limpieza universal de ruido MSI/Wix/DigiCert.
- Se reconstruyeron `scanner-tooling-api` y `scanner-tooling-worker`, y se validaron API/worker healthy con herramientas del worker disponibles en `/opt/scanner/tools/bin`.
