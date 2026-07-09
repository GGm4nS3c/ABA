# Tests Y Validaciones

## Imports Críticos

```bash
source scripts/ops/load-scanner-env
"$SCANNER_PYTHON" -c "import scanner_api.main, scanner_worker.tasks, scanner_mcp.server"
```

## Python

```bash
source scripts/ops/load-scanner-env
"$SCANNER_PYTHON" mcp-server/tests/test_vulnerability_rules.py
```

Si `pytest` está instalado:

```bash
PYTHONPATH="$PYTHONPATH" "$SCANNER_PYTHON" -m pytest mcp-server/tests
```

## Frontend

```bash
cd apps/scanner-web
npx tsc --noEmit
npm run build
```

## Docker

Validar compose:

```bash
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl status
curl http://localhost:8001/api/v1/health
curl "http://localhost:${WEB_PORT:-3443}"
```

Validar herramientas del worker:

```bash
scripts/docker/aba-docker-wsl validate
```

No ejecutes escaneos como parte de validación salvo petición explícita.
