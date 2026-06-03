# AGENTS.md

Guía canónica para Codex, Claude y cualquier IA que trabaje en este repo.

## Principios

- No lances escaneos salvo que el usuario lo pida explícitamente.
- No escribas resultados dentro del repo; los resultados viven en `SCANNER_RESULTS_ROOT`.
- Usa Docker Compose desde WSL como runtime principal de validación; WSL/systemd queda como legacy.
- Las detecciones deterministas viven en Python y YAML; las skills/agentes solo guían IA.
- No cambies contratos públicos sin actualizar `docs/contracts/`.

## Estructura Del Proyecto

- `apps/scanner-web/`: frontend Next.js.
- `apps/scanner-api/`: API FastAPI.
- `apps/scanner-worker/`: worker Celery.
- `packages/scanner-core/`: core compartido.
- `mcp-server/`: adaptador MCP y lanes heredados.
- `rules/`: reglas deterministas.
- `scripts/docker/`: scripts Docker WSL-first.
- `scripts/ops/`: scripts legacy WSL/systemd.
- `tools/bin/`: herramientas externas descargadas.
- `.agents/skills/`: guías reutilizables para IA.
- `.codex/agents/`: perfiles de subagentes.

## Variables De Entorno

- `SCANNER_REPO_ROOT`: raíz del repo.
- `SCANNER_RESULTS_ROOT`: raíz externa de resultados fuera de Docker, por defecto `~/aba-scanner-data/results`.
- `SCANNER_CONFIG_DIR`: directorio de config, por defecto `${SCANNER_REPO_ROOT}/config`.
- `SCANNER_TOOLS_DIR`: binarios externos, por defecto `${SCANNER_REPO_ROOT}/tools/bin`.
- `SCANNER_PYTHON`: Python runtime, por defecto `${SCANNER_REPO_ROOT}/mcp-server/.venv/bin/python`.

## Comandos Útiles

```bash
scripts/docker/aba-docker-wsl init
scripts/docker/aba-docker-wsl build
scripts/docker/aba-docker-wsl up
scripts/docker/aba-docker-wsl validate
source scripts/ops/load-scanner-env
scripts/ops/aba-scannerctl status
scripts/ops/aba-scannerctl restart
PYTHONPATH="$PYTHONPATH" "$SCANNER_PYTHON" -c "import scanner_api.main, scanner_worker.tasks, scanner_mcp.server"
cd apps/scanner-web && npx tsc --noEmit
```

## IA Vs Scripts

- `rules/*.yaml` y `mcp-server/src/scanner_mcp/vulnerability_rules.py` ejecutan vulnerabilidades Android sin IA.
- `packages/scanner-core/src/scanner_core/intelligence_runner.py` ejecuta revisión semántica opcional por buckets.
- `.agents/skills/` y `.codex/agents/` son contexto para Codex/IA; no reemplazan reglas deterministas.

## Contratos Que Debes Preservar

- API HTTP y WebSocket bajo `apps/scanner-api`.
- Jobs y eventos en `packages/scanner-core/src/scanner_core/models.py`.
- Layout persistido bajo `readable/`, `script-results/` y `ai-results/`.
- Buckets actuales: `domains`, `urls`, `endpoints`, `ips`, `secrets`.
- `api_endpoints` solo es compatibilidad histórica; no escribirlo en corridas nuevas.

## Antes De Modificar

Lee:

- `docs/README.md`
- `docs/architecture/overview.md`
- `docs/contracts/results-layout.md`
- `docs/contracts/observables.md`
- La skill aplicable en `.agents/skills/`
