---
name: synthesize-artifact-intelligence
description: Use when consolidating category-level intelligence reviews into a compact JSON summary for scanner results.
---

Use this skill when changing or applying the final intelligence synthesis stage of the scanner.

## Workflow

1. Read only the structured payload produced from category reviews.
2. Summarize the strongest validated signal, the most relevant discarded noise, and the residual limitations.
3. Keep the output compact and structured.
4. Return structured JSON only; do not switch to prose.

## Guardrails

- Do not invent observables that were not present in the reviews.
- Do not restate the full inventory; prioritize only the top signal.
- Preserve ambiguity when the upstream reviews are inconclusive.
