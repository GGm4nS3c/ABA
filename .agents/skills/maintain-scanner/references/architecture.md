# Scanner Architecture Reference

- Legacy MCP entrypoint: `../../../../mcp-server/src/scanner_mcp/server.py`
- Docker MCP entrypoint: `../../../../mcp-server/src/scanner_mcp/docker_server.py`
- Shared config: `../../../../mcp-server/src/scanner_mcp/config.py`
- Results store: `../../../../mcp-server/src/scanner_mcp/results_store.py`
- Analysis synthesis: `../../../../mcp-server/src/scanner_mcp/analysis.py`
- Lane import facades: `../../../../mcp-server/src/scanner_mcp/lanes/`
- Human docs: `../../../../docs/`
- Project knowledge: `../../../../.agents/skills/`

Preferred organization rules:

- put reusable knowledge in project skills under `.agents/skills/`
- keep `SKILL.md` concise
- move detailed guidance into `references/`
- do not mix persisted outputs with repo code
