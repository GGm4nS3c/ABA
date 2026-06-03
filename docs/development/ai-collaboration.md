# Colaboración Con IA

## Archivos

- `AGENTS.md`: guía principal para Codex, Claude y agentes.
- `.agents/skills/`: conocimiento reusable.
- `.codex/agents/`: perfiles de subagentes.

## Uso

- Skills/agentes ayudan a interpretar, sintetizar o mantener el scanner.
- No ejecutan detecciones deterministas por sí mismos.
- Las reglas reales de vulnerabilidades viven en `rules/` y Python.

## Agentes Principales

- `scanner_maintainer`
- `apk_static_specialist`
- `firmware_static_specialist`
- `network_surface_specialist`
- `request_reconstruction_specialist`
- `secret_material_specialist`
- `intelligence_synthesizer_specialist`
