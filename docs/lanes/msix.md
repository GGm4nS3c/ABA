# MSIX/AppX Lane

- Tipos aceptados: `.msix`, `.appx`, `.msixbundle` y `.appxbundle`.
- Entry tool: `binary_smoke_test` con análisis específico de paquete Windows.
- Objetivo: inventariar identidad, publisher, capabilities, aplicaciones, extensiones, dependencias, firma y PE incluidos.

## Flujo

1. Clasificar por estructura ZIP y manifiestos AppX, no solo por extensión.
2. Leer `AppxManifest.xml` o `AppxBundleManifest.xml` y `AppxBlockMap.xml`.
3. Inspeccionar metadatos públicos de `AppxSignature.p7x` con OpenSSL.
4. Materializar el contenido de forma segura bajo `readable/materialized/`.
5. Priorizar ejecutables declarados por el manifiesto e inventariar PE extraídos.
6. Ejecutar `file` y `rabin2` sobre PE; limitar `capa` y FLOSS a una muestra priorizada.
7. Extraer dominios, URLs, endpoints, IPs y secretos con el flujo común.

## Herramientas

- `unzip`/Python `zipfile`: estructura y materialización.
- `openssl`: identidad CMS/PKCS#7 disponible en la firma.
- `file` y `rabin2`: metadatos de PE.
- `capa` y FLOSS: capacidades y strings ofuscados en PE priorizados.

## Límites Y Seguridad

- El paquete nunca se instala ni ejecuta.
- Se bloquean rutas absolutas, traversal y symlinks durante la extracción.
- `capa` y FLOSS no se ejecutan sobre el contenedor MSIX/AppX completo.
- La lectura del firmante no equivale a validar la cadena, revocación o confianza criptográfica de la firma.
- Los bundles respetan los límites globales de profundidad, tamaño por archivo y bytes materializados.
