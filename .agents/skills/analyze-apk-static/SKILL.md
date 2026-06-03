---
name: analyze-apk-static
description: Use when working on APK static analysis, Android IOC extraction, hardcoded secrets, MobSF integration, or Android vulnerability rules in this scanner project.
---

Use this skill when changing the APK lane of the scanner.

## Workflow

1. Read `references/apk-workflow.md` for the lane flow and current toolchain.
2. Read `references/android-rules.md` when the task touches Oversecured-style detections or Android vulnerability logic.
3. Read `references/oversecured-android-vulnerability-kb.md` when adding or tuning Android vulnerability classes.
4. Prefer changing scanner behavior in the MCP implementation before adding one-off scripts.
5. Preserve the normalized report contract: `artifact`, `scan`, `findings`, `artifacts`, `raw_results`, `summary`, `analysis`.

## Additional resources

- For the current human-facing lane summary, see `../../../docs/lanes/apk.md`
- For the current results layout, see `../../../docs/contracts/results-layout.md`
