# scanner-mcp

This package exposes two MCP entrypoints:

- `scanner-mcp`: legacy local/WSL MCP that can execute scanner lanes directly.
- `scanner-docker-mcp`: portable MCP that calls the Docker scanner API and never executes local analysis binaries.

Use `scanner-docker-mcp` for VS Code/Codex/Claude operation on new machines.

The scanner is intentionally focused on static analysis and IOC extraction:

- IPs
- domains and hostnames
- endpoints
- URLs
- candidate secrets

Every persisted analysis now also generates:

- `analysis.json` with structured analytical synthesis
- `analysis.md` with a human-readable report in Spanish
- identity inference based on local evidence first and web enrichment second

## Tools

### scanner-docker-mcp

- `docker_healthcheck`
- `list_projects`
- `create_project`
- `submit_scan`
- `job_status`
- `job_events`
- `cancel_job`
- `get_report`
- `get_analysis`
- `list_artifacts`
- `read_artifact`
- `search_artifacts`
- `get_observables`
- `review_embedded_apk`
- `review_embedded_artifact`

### scanner-mcp legacy

- `tool_healthcheck`
- `mobsf_healthcheck`
- `mobsf_static_analysis`
- `apk_smoke_test`
- `apk_static_analysis`
- `elf_static_analysis`
- `binary_smoke_test`
- `firmware_smoke_test`
- `firmware_static_analysis`

`apk_static_analysis` extends the APK lane with:

- `MobSF` static analysis, using local Docker or an external instance configured from `config/mobsf.local.yaml`
- `trufflehog` on decompiled output with `--no-verification`
- `gitleaks` on `jadx/` and `apktool/` output with default rules plus `rules/gitleaks.toml`
- regex extraction for domains, URLs, repo URLs and common secret formats
- lightweight base64/hex decoding for embedded hardcoded strings
- Android vulnerability findings from `rules/android_oversecured_v1.yaml`
- mandatory `project_name` input for analysis tools
- automatic persistence of each scan under the external results root configured in `config/scanner.local.yaml`
- direct return of a normalized report contract with `artifact`, `scan`, `findings`, `artifacts`, `raw_results`, `summary` and `analysis`

`elf_static_analysis` adds a Linux/embedded ELF lane with:

- `file`, `readelf`, `objdump`, `rabin2` and `strings`
- IOC extraction for domains, IPs, URLs, repo URLs and candidate secrets
- protocol-aware endpoint detection for `http(s)`, `mqtt(s)` and `wss`
- a simple legibility assessment so stripped binaries are flagged as triage-only unless deeper RE is needed
- static reversing hints derived from `.agents/skills/analyze-firmware-static/references/binary-analysis-patterns.md` when the binary shape requires manual follow-up
- automatic persistence under `Project_<project_name>/ELF_Results/<artifact_name>/`

`binary_smoke_test` remains a lightweight PE-oriented check around `capa` and `FLOSS`; use `elf_static_analysis` for Linux/embedded ELF binaries.

`firmware_static_analysis` applies the same static-first approach to firmware packages and blobs:

- resolves container packages such as `zip` or `tar` before deeper analysis
- runs `unblob` on each embedded blob
- scans extracted text/config content for domains, hostnames, IPs, URLs, templated local endpoints, PEM private keys and candidate secrets
- finds embedded ELF files and applies the ELF triage lane to them
- aggregates and persists the final report under `Project_<project_name>/Firmware_Results/<artifact_name>/`

## Scanner config

The shared scanner config lives at:

- local file: `${SCANNER_CONFIG_DIR:-${SCANNER_REPO_ROOT}/config}/scanner.local.yaml`
- example template: `${SCANNER_CONFIG_DIR:-${SCANNER_REPO_ROOT}/config}/scanner.example.yaml`

It defines:

- external results root, default `${SCANNER_RESULTS_ROOT:-/home/ggm4n/ABA_SCANS}`
- project prefix, default `Project_`
- result directory names per normalized artifact type
- supported extensions per MCP analysis lane

`tool_healthcheck` reports the scanner config state alongside tool availability.

The vulnerability engine is based on `regex + heuristics` across:

- `AndroidManifest.xml`
- `res/xml`
- Jadx Java output
- apktool smali output

Optional future improvements:

- `androguard` for manifest/component/DEX parsing
- `pypdf` or `poppler-utils` for importing future PDF reports into the rule catalog
- MobSF dynamic analysis via emulator/ADB once the dynamic block in `config/mobsf.local.yaml` is enabled and wired

## MobSF config

The server loads MobSF config from:

- local file: `${SCANNER_CONFIG_DIR:-${SCANNER_REPO_ROOT}/config}/mobsf.local.yaml`
- example template: `${SCANNER_CONFIG_DIR:-${SCANNER_REPO_ROOT}/config}/mobsf.example.yaml`

Supported modes:

- `auto`: use `external` if `external.base_url` and `external.api_key` are set, otherwise use `docker`
- `docker`: use local Docker and the `docker.*` block
- `external`: use an already-running MobSF instance and the `external.*` block

`tool_healthcheck` now reports MobSF config state, selected mode, reachability and API key presence.

If MobSF fails, `apk_static_analysis` still returns the rest of the APK analysis and degrades to `partial_success`.

## Docker

If Docker is not installed yet in this WSL, these are the intended commands:

```bash
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo systemctl enable --now docker
sudo groupadd docker || true
sudo usermod -aG docker $USER
newgrp docker
docker run hello-world
```

To run MobSF manually in Docker:

```bash
sudo docker pull opensecurity/mobile-security-framework-mobsf:latest
sudo docker run -d --rm \
  --name scanner-mobsf \
  -p 8000:8000 \
  opensecurity/mobile-security-framework-mobsf:latest
```

If you want the Python-side optional research tooling in this project:

```bash
pip install -e '.[research]'
```

## Setup

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}/mcp-server"
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

## Run locally

```bash
../scripts/ops/start-scanner-mcp
```

## Register in Codex

Docker-backed MCP:

```bash
codex mcp add scanner-docker -- "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}/bin/start-scanner-docker-mcp"
```

Legacy local MCP:

```bash
codex mcp add scanner -- "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}/bin/start-scanner-mcp"
```

After registering, start a new Codex session so the tools are available in chat.
