# Vendor Tools

Este directorio contiene scripts pequeños de terceros que se versionan con el repo
para que el build Docker del worker sea reproducible y no dependa de URLs externas
que pueden cambiar o devolver 404.

## avbtool

- Uso: inspección de Android Verified Boot, `vbmeta`, descriptores AVB, verity y firmas.
- Origen upstream: AOSP `platform/external/avb`.
- Mirror usado para vendorizar: `https://github.com/AndroidBootloader/platform_external_avb`.
- Archivo origen: `avbtool.py`.
- Commit referenciado: `d6f4c39e9d63bcacc47d97f330a34e0bf4f450cf`.
- Fecha del commit: `2020-05-08`.
- Licencia declarada en el archivo: MIT-style license.

## unpack_bootimg.py

- Uso: desempaquetado de `boot.img`, `init_boot.img` y `vendor_boot.img`.
- Origen upstream: AOSP `platform/system/tools/mkbootimg`.
- Mirror usado para vendorizar: `https://github.com/jbeich/platform_system_tools_mkbootimg`.
- Archivo origen: `unpack_bootimg.py`.
- Commit referenciado: `f85a2fd5640de3688033b0c253c9f1489f223a11`.
- Fecha del commit: `2022-08-10`.
- Licencia declarada en el archivo: Apache License 2.0.

## Actualización

Para actualizar una herramienta vendorized:

1. Descargar una nueva copia desde el upstream o mirror elegido.
2. Verificar que conserva licencia y shebang ejecutable.
3. Actualizar este README con origen, commit y fecha.
4. Ejecutar `python3 -m py_compile` sobre los scripts Python.
5. Reconstruir `worker` con `docker compose build worker`.
