# Contrato De Vulnerabilidades

Las vulnerabilidades deterministas Android se definen en:

- `rules/android_oversecured_v1.yaml`
- `mcp-server/src/scanner_mcp/vulnerability_rules.py`

## Salida

Los hallazgos se exponen como vulnerabilidades en `report.json`, `analysis.json` y la UI de Results en `Análisis de código (configuraciones inseguras)`.

Cada hallazgo debe incluir:

- `rule_id`
- `title`
- `severity`
- `confidence`
- `cwe`
- `owasp`
- `masvs`
- `evidence`
- `remediation`

## Criterio

Las reglas deben ser de señal razonable: combinar regex, contexto, superficie y evidencia. Evitar reglas puramente genéricas que generen ruido alto.
