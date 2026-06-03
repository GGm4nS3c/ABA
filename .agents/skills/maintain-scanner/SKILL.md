---
name: maintain-scanner
description: Use when changing scanner architecture, MCP contracts, result persistence, repo structure, or shared configuration in this project.
---

Use this skill when modifying the scanner itself rather than analyzing a sample.

## Workflow

1. Read `references/architecture.md` for the current code and knowledge layout.
2. Read `references/results-contract.md` before changing persistence, result paths or report metadata.
3. Preserve the normalized report shape across lanes unless the task explicitly changes the contract.
4. Keep code and persisted results separated. New scanner outputs must not go to `scanner-tooling/artifacts` or `scanner-tooling/reports`.

## Additional resources

- Human architecture doc: `../../../docs/architecture/overview.md`
- Skills index: `../../../docs/skills-index.md`
