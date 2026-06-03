# APK Lane

- Entry tools: `apk_smoke_test`, `apk_static_analysis`, `mobsf_static_analysis`
- Required input: `apk_path`, `project_name`
- Core outputs:
  - domains
  - URLs
  - repo URLs
  - endpoints
  - candidate secrets
  - Android vulnerabilities
  - MobSF findings when enabled

## Main components

- `apktool`
- `jadx`
- `apkleaks`
- `MobSF`
- `trufflehog`
- `gitleaks`
- regex + decode pass
- Android rules from `rules/android_oversecured_v1.yaml`

## Flow

1. Clasificación del APK.
2. Materialización legible en `readable/jadx` y `readable/apktool`.
3. Análisis determinista: secretos, strings, vulnerabilidades y tool outputs.
4. Extracción de observables raw: `domains`, `urls`, `endpoints`, `ips`, `secrets`.
5. Limpieza determinista y prefiltrado.
6. IA opcional si el job activa `enable_intelligence`.
7. Persistencia final en `report.json`, `analysis.json` y `analysis.md`.

## Notes

- `endpoints` reemplaza a `api_endpoints` en corridas nuevas.
- Las vulnerabilidades Android no dependen de IA.
- MobSF es externo/opcional y se controla desde settings/config.
