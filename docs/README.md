# Documentación Del Scanner

## Arquitectura

- `architecture/overview.md`: visión general y capas runtime.
- `architecture/data-flow.md`: flujo desde upload hasta resultados.
- `architecture/runtime.md`: procesos, entrypoints y variables runtime.
- `architecture/module-map.md`: mapa de módulos y responsabilidades.

## Contratos

- `contracts/configuration.md`: configuración portable y variables.
- `contracts/results-layout.md`: layout persistido.
- `contracts/observables.md`: buckets, raw, cleaned, pre-ai e IA.
- `contracts/vulnerabilities.md`: reglas Android y salida de vulnerabilidades.
- `contracts/intelligence.md`: uso de Codex/IA y agentes.

## Deploy

- `deployment/systemd-services.md`: runtime local WSL/systemd.
- `deployment/docker-wsl.md`: runtime recomendado Docker Compose desde WSL.
- `deployment/scanner-docker-mcp.md`: MCP portable para agentes/VS Code sobre la API Docker.
- `deployment/docker-prep.md`: estado Docker, contexto exportable y comandos operativos.
- `deployment/docker-export-plan.md`: plan, estado y pendientes de exportación Docker completa.

## Desarrollo

- `development/setup-local.md`: setup local.
- `development/tests.md`: validaciones.
- `development/troubleshooting.md`: fallos comunes.
- `development/ai-collaboration.md`: skills, agents y MCP.
- `change-control/`: estado vivo, planes activos y bitacora local para cambios grandes.

## Lanes

- `lanes/apk.md`
- `lanes/firmware.md`
- `lanes/elf.md`
- `lanes/msix.md`
