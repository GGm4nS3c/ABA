---
name: use-scanner-docker
description: Use when an agent must launch scanner jobs, inspect scanner results, or produce custom reports through the Docker-backed ABA Scanner API/MCP.
---

Use this skill when operating the scanner from Codex, Claude or VS Code.

## Workflow

1. Confirm the user explicitly asked to launch a scan before calling `submit_scan`.
2. Run `docker_healthcheck` first and stop if the Docker API is unavailable.
3. Prefer reading existing evidence before launching work: `get_report`, `get_analysis`, `list_artifacts`, `search_artifacts`, `get_observables`.
4. When launching a scan, use `submit_scan` with `enable_intelligence=false` unless the user explicitly enables IA.
5. For APKs, pass `enable_external_tools=true` only when MobSF/external tooling is desired.
6. For firmware-discovered artifacts, use `review_embedded_apk` or `review_embedded_artifact` instead of copying files out manually.
7. Ground custom reports in persisted paths, snippets, observables and findings returned by the scanner.

## Guardrails

- Do not execute local `jadx`, `apktool`, `strings`, `gitleaks`, `trufflehog`, `capa`, `floss` or firmware tools from the agent.
- Do not perform active network validation unless the user explicitly asks and the scanner supports that flow.
- Do not invent findings that are not present in scanner evidence.
- Do not expose full secrets in chat unless the user explicitly asks for evidence handling and redaction has been considered.

## References

- Docker MCP guide: `../../../docs/deployment/scanner-docker-mcp.md`
- Results layout: `../../../docs/contracts/results-layout.md`
- Observables contract: `../../../docs/contracts/observables.md`
