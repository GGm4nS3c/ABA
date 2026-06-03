# scanner-api

FastAPI backend for uploads, jobs, settings and live event streaming.

## Run

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}"
source scripts/ops/load-scanner-env
"$SCANNER_REPO_ROOT/mcp-server/.venv/bin/uvicorn" scanner_api.main:app --host 0.0.0.0 --port 8001
```

## Endpoints

- `POST /api/v1/jobs`
- `GET /api/v1/jobs`
- `GET /api/v1/jobs/{job_id}`
- `WS /api/v1/jobs/{job_id}/events`
- `GET/PUT /api/v1/settings/{scanner|mobsf|tools}`
- `GET/PUT /api/v1/settings/skills`
