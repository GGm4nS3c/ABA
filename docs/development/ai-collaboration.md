# Colaboración Con IA

## Archivos

- `AGENTS.md`: guía principal para Codex, Claude y agentes.
- `docs/change-control/CURRENT_STATUS.md`: estado vivo que debe leerse al retomar.
- `docs/change-control/active/`: planes grandes en curso.
- `.agents/skills/`: conocimiento reusable.
- `.codex/agents/`: perfiles de subagentes.
- `bin/start-scanner-docker-mcp`: MCP recomendado para operar contra Docker.

## Uso

- Skills/agentes ayudan a interpretar, sintetizar o mantener el scanner.
- No ejecutan detecciones deterministas por sí mismos.
- Cuando necesiten lanzar o consultar escaneos, deben usar `scanner-docker` o la API Docker.
- El MCP legacy `scanner` solo se usa para compatibilidad local/WSL si el usuario lo pide.
- Las reglas reales de vulnerabilidades viven en `rules/` y Python.
- Para cambios grandes, crea o actualiza un plan en `docs/change-control/active/` antes de modificar código.
- Al retomar una sesión, lee `CURRENT_STATUS.md`, revisa planes activos y ejecuta `git status --short --branch`.

## Agentes Principales

- `scanner_maintainer`
- `apk_static_specialist`
- `firmware_static_specialist`
- `network_surface_specialist`
- `request_reconstruction_specialist`
- `secret_material_specialist`
- `intelligence_synthesizer_specialist`
