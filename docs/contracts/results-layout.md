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

## Reglas

- `relative_path` debe apuntar al layout final persistido.
- No escribir nuevas corridas en `artifacts/` ni `reports/` dentro del repo.
- No migrar resultados históricos en esta fase.
