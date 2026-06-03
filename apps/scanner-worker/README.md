# scanner-worker

Celery worker for long-running scanner jobs.

## Run

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}"
source scripts/ops/load-scanner-env
"$SCANNER_REPO_ROOT/mcp-server/.venv/bin/celery" -A scanner_worker.celery_app.celery_app worker --loglevel=info
```

The worker uses the same `platform.local.yaml` runtime settings as the API.
