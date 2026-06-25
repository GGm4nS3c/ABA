# Scanner Docker MCP Y Operacion Agent-Friendly

Estado: completed
Creado: 2026-06-25
Owner: Codex/humano

## Objetivo

Agregar un MCP `scanner-docker` y comandos operativos que permitan a Codex/Claude/VS Code usar el scanner Docker por API, sin ejecutar binarios locales de WSL. El flujo manual por web se conserva.

## Decisiones

- `scanner-docker` sera un MCP nuevo separado del MCP legacy `scanner`.
- El MCP Docker consume `http://localhost:8001` por defecto, configurable con `SCANNER_DOCKER_API_BASE_URL`.
- La ejecucion real queda en Docker: API -> worker -> herramientas dentro del contenedor.
- Los agentes/skills leen reportes, artefactos y observables por API antes de hacer analisis custom.
- No se lanzan escaneos en validacion salvo autorizacion explicita del usuario.

## Checklist

- [x] Revisar estado Git/remoto y documentacion actual.
- [x] Revisar endpoints API disponibles para jobs, reportes, artefactos y observables.
- [x] Implementar cliente HTTP Docker API para MCP.
- [x] Exponer tools MCP `scanner-docker`.
- [x] Agregar wrapper de arranque para registrar MCP en Codex/VS Code.
- [x] Agregar comando script para lanzar escaneos via API Docker.
- [x] Actualizar AGENTS/docs/skills/agentes.
- [x] Validar imports/tests sin lanzar escaneos.
- [x] Commit y push.

## Validacion Esperada

- `python -m py_compile` sobre el nuevo MCP.
- Tests unitarios del cliente MCP Docker.
- `scripts/docker/aba-docker-wsl validate`.
- `scanner-docker healthcheck` o equivalente importable.
- No aparecen rutas a binarios locales como requisito del flujo Docker-backed.

## Riesgos

- El MCP cliente puede leer artefactos locales para subirlos; el path debe existir en el host donde corre el MCP.
- Si la API Docker no esta levantada, las tools deben devolver error claro, no intentar ejecutar binarios.
- Las credenciales/API keys no deben imprimirse en errores.

## Evidencia De Validacion

- `PYTHONPATH=mcp-server/src python3 -m py_compile mcp-server/src/scanner_mcp/docker_server.py`: OK.
- `PYTHONPATH=mcp-server/src python3 -m unittest mcp-server/tests/test_docker_server.py`: 4 tests OK.
- `bash -n scripts/docker/aba-docker-wsl`: OK.
- `zsh -n scripts/docker/start-scanner-docker-mcp && zsh -n bin/start-scanner-docker-mcp`: OK.
- `PYTHONPATH=mcp-server/src python3 - <<'PY' ... docker_healthcheck ...`: OK contra API Docker real, sin lanzar escaneos.
- `PYTHONPATH=mcp-server/src python3 -m unittest mcp-server/tests/test_docker_server.py mcp-server/tests/test_mobsf.py mcp-server/tests/test_server_mobsf.py`: 13 tests OK.
- `PYTHONPATH=mcp-server/src:packages/scanner-core/src python3 -m py_compile ...`: OK.
- `scripts/docker/aba-docker-wsl validate`: OK.
- `git diff --check`: OK.
- Commit local creado: `9a3c338` (`feat: add docker-backed scanner mcp`).
