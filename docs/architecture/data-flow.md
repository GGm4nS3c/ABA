# Flujo De Datos

## Job Web

1. El usuario crea o selecciona un proyecto.
2. La UI sube un artefacto a `scanner-api`.
3. La API guarda metadata en DB y artefacto en storage.
4. El worker consume el job desde Celery.
5. `scanner-core` clasifica el artefacto y selecciona lane.
6. El runtime `scanner_mcp` ejecuta herramientas deterministas.
7. Se persiste el layout final en `SCANNER_RESULTS_ROOT`.
8. Si `enable_intelligence=true`, se ejecuta prefiltrado e IA.
9. La UI reconstruye estado desde REST y eventos WebSocket.

## Orden Conceptual De Análisis

```text
materialización -> clasificación -> análisis determinista -> observables raw
-> prefiltrado -> IA opcional -> síntesis -> report.json/analysis.json/analysis.md
```

## Resultados

`report.json` es el contrato operativo completo; `analysis.json` es una vista analítica derivada; `analysis.md` es la versión humana.
