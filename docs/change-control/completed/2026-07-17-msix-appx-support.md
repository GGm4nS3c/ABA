# Soporte MSIX/AppX

Estado: completed
Creado: 2026-07-17
Completado: 2026-07-17
Owner: Codex/humano

## Objetivo

Agregar soporte deterministico y portable para instaladores Windows MSIX/AppX y sus bundles, sin tratarlos como firmware ni como contenedores MSI.

## Alcance Completado

- [x] Aceptar `.msix`, `.appx`, `.msixbundle` y `.appxbundle` en UI, API/config y CLI.
- [x] Clasificar por estructura ZIP usando `AppxManifest.xml`, `AppxBundleManifest.xml`, `AppxBlockMap.xml` y `AppxSignature.p7x`.
- [x] Persistir resultados en `MSIX_Results`, `APPX_Results`, `MSIXBundle_Results` o `APPXBundle_Results` conservando el tipo real.
- [x] Materializar paquetes y bundles como ZIP bajo `readable/`, con rechazo de traversal, paths absolutos y symlinks.
- [x] Inventariar manifiesto, identidad, publisher, capabilities, aplicaciones, dependencias, extensiones y full trust.
- [x] Inventariar PE extraidos y aplicar `file`/`rabin2`; limitar el analisis profundo con `capa`/FLOSS.
- [x] Evitar `capa`/FLOSS directo sobre el contenedor MSIX/AppX.
- [x] Mantener extraccion de strings, observables y secretos sobre el contenido materializado.
- [x] Anadir pruebas de clasificacion, configuracion, materializacion segura y contrato de resultados.
- [x] Anadir card de paquete Windows y aceptar extensiones en el formulario web.
- [x] Actualizar documentacion operativa y ejemplos Docker/MCP.
- [x] Reconstruir `api`, `worker` y `web` y validar salud sin lanzar un escaneo real.

## Decisiones

- MSIX/AppX son tipos publicos propios; para Codex se normalizan como `binary` hasta contar con un especialista dedicado.
- Los bundles se materializan recursivamente hasta los limites existentes y los paquetes interiores conservan evidencia de origen.
- El analisis es estatico y offline; no instala ni ejecuta el paquete.
- La firma `AppxSignature.p7x` se inspecciona como PKCS#7 para obtener metadata. No se afirma una validacion criptografica completa.
- Se limitan archivos de metadata a 4 MiB, firma a 16 MiB y PE individual a 32 MiB; se inventarian hasta 12 PE y se analizan profundamente hasta 4.

## Evidencia De Implementacion

- Clasificacion sintetica dentro del worker: `msix` con routing `binary_smoke_test`.
- `scanner-core`: 45/45 tests OK dentro de Docker.
- `mcp-server`: 102/102 tests OK dentro de Docker.
- `scanner-api`: 20/20 tests OK dentro de Docker.
- `scanner-worker`: 2/2 tests OK dentro de Docker.
- Frontend: `npx tsc --noEmit` OK y build de Next.js OK durante la construccion de imagen.
- `docker compose --env-file .env.docker config --quiet`: OK.
- `api`, `worker` y `web`: healthy tras recreacion.
- API: `GET /api/v1/health` respondio `ok=true`.
- Frontend: `http://localhost:3443` respondio HTTP 200.
- Herramientas verificadas en el worker: `unzip`, `file`, `openssl`, `rabin2`, `capa`, `floss`, `syft` y `grype`.
- Syft 1.27.1 y Grype 0.96.0 ejecutables dentro de la imagen.
- No se creo ningun proyecto ni job y no se lanzo un escaneo real.

## Robustez Docker Anadida

- La instalacion APT del worker quedo separada de la descarga de herramientas para mejorar cache y recuperacion.
- Las descargas externas usan archivos `.part`, reintentos, timeout y HTTP/1.1.
- Syft y Grype se instalan desde releases versionados, evitando instaladores remotos que podian aceptar descargas truncadas.

## Riesgos Residuales

- La validez criptografica de `AppxSignature.p7x` debe verificarse con tooling Windows si el caso exige confianza de firma end-to-end.
- Bundles con multiples arquitecturas pueden aumentar materializacion y observables; aplican los limites y la deduplicacion existentes.
- El build web informo dependencias npm con una vulnerabilidad moderada y una alta preexistentes; se debe tratar en un cambio separado para no mezclar actualizaciones de dependencias con este soporte.
- Falta validacion end-to-end con una muestra MSIX/AppX real; requiere autorizacion explicita para lanzar el escaneo.
