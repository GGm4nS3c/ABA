---
name: analyze-firmware-static
description: Use when working on firmware static analysis, unblob extraction, embedded ELF triage, firmware IOC extraction, templated endpoints, or PEM secret detection in this scanner project.
---

Use this skill when changing the firmware lane or related embedded ELF handling.

## Workflow

1. Read `references/firmware-workflow.md` for the extraction and aggregation flow.
2. Read `references/embedded-binary-patterns.md` when the task touches stripped ELF binaries or embedded reverse engineering hints.
3. Read `references/binary-analysis-patterns.md` when deeper static IOC hunting is needed for compiled binaries.
4. Keep the lane static-first: container resolution, filesystem extraction, text IOC extraction, embedded ELF triage, aggregate, persist.
5. Preserve the normalized report contract and external results layout.

## Additional resources

- Human-facing lane summary: `../../../docs/lanes/firmware.md`
- Results layout: `../../../docs/contracts/results-layout.md`
