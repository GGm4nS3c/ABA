# Contrato De Inteligencia IA

La IA es opcional por job. Si `enable_intelligence=false`, el scanner debe completar con análisis determinista.

## Buckets IA

- `domains`
- `urls`
- `endpoints`
- `ips`
- `secrets`
- `summary`

## Agentes

- `network_surface_specialist`: domains, urls, ips.
- `request_reconstruction_specialist`: endpoints y request variants.
- `secret_material_specialist`: secrets y PKI.
- `intelligence_synthesizer_specialist`: resumen final.

## Reglas

- No hacer validación activa de hosts.
- No enviar archivos completos a IA.
- Usar payload compacto con valor, ubicación primaria, snippet corto y conteo de ubicaciones adicionales.
- Persistir salidas bajo `ai-results/intelligence/`.
