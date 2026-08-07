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

## 2026-07-17

- Se implemento soporte estatico para `.msix`, `.appx`, `.msixbundle` y `.appxbundle`.
- Se agrego clasificacion por manifiestos internos, materializacion ZIP segura, metadata de paquete, capabilities, full trust, firma PKCS#7 e inventario/analisis acotado de PE embebidos.
- Se agregaron tipos de resultados dedicados, configuracion portable, aceptacion en UI/CLI, card de Results, documentacion de lane y pruebas unitarias.
- Se separo la capa APT del worker de la instalacion de herramientas para mejorar cache y recuperacion de builds.
- Se endurecieron descargas externas con reintentos, archivos parciales, timeout y HTTP/1.1; Syft/Grype ahora se instalan desde releases versionados.
- Se reconstruyeron y recrearon `api`, `worker` y `web`; todos quedaron healthy.
- Validaciones Docker: core 45/45, MCP 102/102, API 20/20 y worker 2/2.
- No se lanzo un escaneo real; la validacion end-to-end con una muestra MSIX/AppX queda sujeta a autorizacion explicita.
