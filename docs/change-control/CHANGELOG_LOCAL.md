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

## 2026-06-24

- Se inicio el plan `2026-06-24-docker-mobsf-github-backup`.
- Se integro MobSF como servicio del compose base, expuesto en `http://localhost:8000` y accesible internamente como `http://mobsf:8000`.
- Se activo MobSF en la configuracion Docker versionada y se documento `MOBSF_API_KEY` como secreto local no versionable.
- Se amplio `.gitignore` para excluir muestras y artefactos pesados como `APKs/`, APKs, MSI, CAB e imagenes.
- Se configuro el remoto `https://github.com/GGm4nS3c/ABA.git` y el usuario confirmo push de `main`.
- Se inicio el plan `2026-06-25-scanner-docker-mcp` para operar escaneos y resultados desde agentes/VS Code por API Docker.
- Se agrego el MCP `scanner-docker`, el wrapper `bin/start-scanner-docker-mcp`, la skill `use-scanner-docker` y el comando `scripts/docker/aba-docker-wsl scan`.
