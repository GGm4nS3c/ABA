---
name: maintain-scanner
description: Use when changing scanner architecture, MCP contracts, result persistence, repo structure, or shared configuration in this project.
---

Use this skill when modifying the scanner itself rather than analyzing a sample.

## Workflow

1. Read `../../../docs/change-control/CURRENT_STATUS.md`.
2. Review active plans in `../../../docs/change-control/active/`.
3. Run `git status --short --branch` before editing.
4. Read `references/architecture.md` for the current code and knowledge layout.
5. Read `references/results-contract.md` before changing persistence, result paths or report metadata.
6. Preserve the normalized report shape across lanes unless the task explicitly changes the contract.
7. Keep code and persisted results separated. New scanner outputs must not go to `scanner-tooling/artifacts` or `scanner-tooling/reports`.

## Large changes

- Create or update a Markdown plan in `../../../docs/change-control/active/` before implementing migrations, cross-lane pipeline changes, Docker runtime changes, global filters, UI redesigns, or contract changes.
- Update the active plan with completed steps, real validation commands, residual risks and next steps.
- Move completed plans to `../../../docs/change-control/completed/` only after the implementation and validation are done.

## Additional resources

- Human architecture doc: `../../../docs/architecture/overview.md`
- Skills index: `../../../docs/skills-index.md`
