# Skills Y Agentes

Este archivo queda como índice corto de compatibilidad. La guía completa está en `development/ai-collaboration.md` y `../AGENTS.md`.

## Skills

- `analyze-apk-static`: APK, MobSF, jadx/apktool, secretos Android y reglas OWASP/MASVS.
- `analyze-firmware-static`: firmware, rootfs, ELF embebidos, endpoints y secretos.
- `analyze-network-observables`: domains, urls, endpoints e ips.
- `analyze-secret-observables`: secrets, certificados, PKI y keystores.
- `synthesize-artifact-intelligence`: resumen final IA.
- `maintain-scanner`: arquitectura, contratos, MCP, persistencia y estructura.
- `use-scanner-docker`: operar escaneos y leer resultados a traves del MCP/API Docker.

## Agentes

- `scanner_maintainer`
- `apk_static_specialist`
- `firmware_static_specialist`
- `network_surface_specialist`
- `request_reconstruction_specialist`
- `secret_material_specialist`
- `intelligence_synthesizer_specialist`

## Regla

Skills/agentes son conocimiento para IA; las detecciones deterministas viven en Python y YAML.
Para ejecutar o consultar escaneos desde IA/VS Code, usar `scanner-docker`; no depender de binarios locales.
