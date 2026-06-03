---
name: analyze-secret-observables
description: Use when reviewing extracted API keys, tokens, JWTs, certificates, private keys, hashes, or keystores for sensitivity and likely validity.
---

Use this skill when changing or applying the secret intelligence review stage of the scanner.

## Workflow

1. Consume only the compact payload prepared by the pipeline.
2. Distinguish public trust material from authentication material.
3. Preserve uncertainty for hashes, identifiers, and context-dependent values.
4. Return structured JSON only; do not switch to free-form narrative.

## Guardrails

- Do not treat public CA certificates as secrets by default.
- Do not claim a secret is exploitable unless the payload provides enough context.
- Keep recommendations short and operational.
