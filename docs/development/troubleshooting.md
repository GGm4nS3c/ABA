# Troubleshooting

## MobSF No Responde Desde WSL

En Docker Desktop puede responder desde Windows como `localhost` y desde WSL como `host.docker.internal`. Revisa `config/mobsf.local.yaml`.

## Tools No Aparecen En PATH

Ejecuta:

```bash
source scripts/ops/load-scanner-env
which payload-dumper-go syft grype gitleaks
```

Los binarios descargados viven en `tools/bin/`; los shims de compatibilidad viven en `bin/`.

## La UI Muestra Jobs Viejos

La metadata vive en la DB/plataforma y los resultados en `SCANNER_RESULTS_ROOT`. Eliminar resultados manualmente no elimina necesariamente metadata de jobs.

## IA Consume Muchos Tokens

Revisa prefilter y cleaned files:

```text
script-results/observables/pre-ai/
script-results/observables/raw/*_cleaned.jsonl
```
