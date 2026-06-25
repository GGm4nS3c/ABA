# Mapa De Módulos

## Plataforma

- `apps/scanner-api/src/scanner_api/main.py`: API, endpoints, WebSocket y lectura de resultados.
- `apps/scanner-worker/src/scanner_worker/tasks.py`: ejecución de jobs y emisión de eventos.
- `apps/scanner-web/`: UI, panels, forms, explorer y vistas de resultados.

## Core

- `scanner_core/orchestrator.py`: flujo principal de análisis.
- `scanner_core/legacy.py`: puente hacia `scanner_mcp`.
- `scanner_core/settings.py`: configuración portable y defaults.
- `scanner_core/tool_resolver.py`: resolución de herramientas externas.
- `scanner_core/intelligence_runner.py`: prefiltrado e IA opcional.
- `scanner_core/result_payloads.py`: compactación de payloads para UI.

## MCP / Runtime De Análisis

- `scanner_mcp/server.py`: MCP legacy y lanes historicas locales.
- `scanner_mcp/docker_server.py`: MCP portable que opera contra la API Docker.
- `scanner_mcp/config.py`: configuración del scanner.
- `scanner_mcp/results_store.py`: persistencia externa.
- `scanner_mcp/mobsf.py`: integración MobSF.
- `scanner_mcp/vulnerability_rules.py`: reglas Android YAML.
- `scanner_mcp/lanes/`: fachadas por lane.

## Conocimiento IA

- `.agents/skills/`: instrucciones reutilizables.
- `.codex/agents/`: subagentes especializados.
- `AGENTS.md`: guía raíz para asistentes.
