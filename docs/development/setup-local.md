# Setup Local

## Entorno

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}"
source scripts/ops/load-scanner-env
```

## Servicios

```bash
scripts/ops/aba-scannerctl restart
scripts/ops/aba-scannerctl status
```

## Frontend

```bash
cd apps/scanner-web
npm install
NEXT_PUBLIC_API_BASE_URL=http://localhost:8001 npm run dev
```

## API Manual

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}"
source scripts/ops/load-scanner-env
"$SCANNER_REPO_ROOT/mcp-server/.venv/bin/uvicorn" scanner_api.main:app --host 0.0.0.0 --port 8001
```
