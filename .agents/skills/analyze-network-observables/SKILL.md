---
name: analyze-network-observables
description: Use when reviewing extracted domains, URLs, endpoints, or IPs for operational relevance versus noise.
---

Use this skill when changing or applying the network intelligence review stage of the scanner.

## Workflow

1. Consume only the compact payload prepared by the pipeline.
2. Stay semantic and offline: classify whether the observable looks operational, contextual, public, internal, or noisy.
3. Preserve uncertainty explicitly when the evidence is ambiguous.
4. Return structured JSON only; do not switch to free-form narrative.

## Guardrails

- Do not assume active validation happened unless the payload says so.
- Treat common library and documentation hosts as likely noise unless there is stronger business context.
- Preserve source paths and observable kinds exactly as received.
