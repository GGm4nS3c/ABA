---
name: analyze-identity-observables
description: Use when reviewing extracted emails, usernames, phone numbers, organizations, or device identifiers for operational relevance.
---

Use this skill when changing or applying the identity intelligence review stage of the scanner.

## Workflow

1. Consume only the compact payload prepared by the pipeline.
2. Classify values as likely real, placeholders, context-dependent, or noise.
3. Keep the verdict grounded in the observable text and source path.
4. Return structured JSON only; do not switch to free-form narrative.

## Guardrails

- Example or demo values should be treated cautiously.
- Do not infer personal identity beyond what the observable actually shows.
- Preserve the original normalized value and source path.
