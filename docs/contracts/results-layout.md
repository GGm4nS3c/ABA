# Contrato De Resultados

Los resultados persistidos viven fuera del repo:

```text
${SCANNER_RESULTS_ROOT}/Project_<project_name>/<Type>_Results/<artifact_name>/
```

## Layout De Corridas Nuevas

```text
readable/
script-results/
ai-results/
report.json
analysis.json
analysis.md
README.md
run.log
persisted-path-map.json
```

## Carpetas

- `readable/`: código decompilado, rootfs, jadx, apktool y material legible.
- `script-results/`: evidencia determinista, tool outputs y observables.
- `ai-results/`: revisiones semánticas, request reconstruction y síntesis Codex.

Para MSIX/AppX, el contenido materializado queda bajo `readable/materialized/` y el inventario específico se persiste en `script-results/tool-outputs/windows-package/analysis.json`. Los PE extraídos conservan sus salidas de `file`, `rabin2`, `capa` y FLOSS bajo `script-results/tool-outputs/windows-package/pe/`.

## Reglas

- `relative_path` debe apuntar al layout final persistido.
- No escribir nuevas corridas en `artifacts/` ni `reports/` dentro del repo.
- No migrar resultados históricos en esta fase.
- La firma `AppxSignature.p7x` se inspecciona de forma estática; el reporte debe distinguir entre identidad del firmante parseada y verificación criptográfica completa.
