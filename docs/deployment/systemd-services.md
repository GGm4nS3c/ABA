# Runtime WSL/Systemd

Este sigue siendo el runtime funcional de la fase 1.

## Comandos

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}"
source scripts/ops/load-scanner-env
scripts/ops/aba-scannerctl status
scripts/ops/aba-scannerctl restart
scripts/ops/aba-scannerctl logs aba-scanner-worker.service
```

Los shims en `bin/` mantienen compatibilidad con comandos antiguos.

## Servicios

- `aba-scanner-redis.service`
- `aba-scanner-api.service`
- `aba-scanner-worker.service`
- `aba-scanner-web.service`
- `aba-scanner.target`

## Variables

Los wrappers leen:

- `SCANNER_REPO_ROOT`
- `SCANNER_RESULTS_ROOT`
- `SCANNER_CONFIG_DIR`
- `SCANNER_TOOLS_DIR`
- `SCANNER_PYTHON`

Si no se definen, usan defaults locales.
