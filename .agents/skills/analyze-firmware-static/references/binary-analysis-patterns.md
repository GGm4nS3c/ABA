# Binary Analysis Patterns for Static IOC Hunting

Firmware static analysis skill reference.

## Scope

This playbook is for static analysis of compiled binaries when the scanner needs to
recover:

- IPs
- domains and hostnames
- APIs and endpoints
- URLs
- candidate secrets

It is not meant to replace deep reverse engineering. It is the shortest path from a
binary to actionable infrastructure and credential intelligence.

## Workflow

1. Classify the binary first.
   - Identify architecture, bitness, interpreter, linkage and whether the sample is stripped.
   - On Linux/embedded ELF, capture `file`, `readelf`, `objdump` and `rabin2 -I`.
2. Pull strings before decompiling broadly.
   - `strings -a -n 6`
   - `rabin2 -zz`
   - Search for URLs, domains, IPs, certificate paths, update paths, config files and auth markers.
3. Group strings into behaviors.
   - Update flow: `download`, `update`, `install`, `registry`, `manifest`, `package`
   - Network flow: `mqtt`, `wss`, `http`, `https`, `proxy`, `Authorization`
   - Crypto flow: `public.key`, `key.pem`, `certificate`, `sha256`, `RSA`, `AES`
4. Use imports to scope the code.
   - Network: `connect`, `socket`, `send`, `recv`, `sendto`, `recvfrom`
   - TLS/PKI: `SSL_*`, `X509_*`, `PEM_*`, `PKCS12_*`
   - Serialization/config: `json_*`, `ini`, `yaml`, `protobuf`
   - Execution/update: `system`, `exec*`, `popen`, `fork`, shell paths
5. Only then move into Ghidra or radare2.
   - Start from recovered strings and imports.
   - Trace callers and xrefs rather than reading the whole binary top-down.

## ARM32 Notes

- Arguments usually flow in `R0-R3`.
- Return values usually come back in `R0`.
- Common prologue: `push {fp, lr}` then frame setup.
- Common epilogue: `pop {fp, pc}`.
- Calls often appear as `BL`.
- For stripped binaries, string xrefs and imported symbols are usually faster than pure CFG reading.

## IOC Hunting Patterns

### Network endpoints

- Look for hardcoded base URLs and path fragments close together.
- If only paths are visible, combine them with nearby host or `base_domain` strings.
- MQTT and WebSocket targets may appear as:
  - `mqtt://`
  - `mqtts://`
  - `ws://`
  - `wss://`

### Certificates and trust

- Interesting strings:
  - `ca.pem`
  - `public.key`
  - `key.pem`
  - `trust store`
  - `pinned public key`
- Useful imports:
  - `X509_check_host`
  - `X509_check_ip_asc`
  - `SSL_CTX_load_verify_locations`
  - `PEM_read_RSA_PUBKEY`
- These usually lead to:
  - host validation
  - pinned key validation
  - custom trust stores
  - update signature verification

### Update and install flows

- Search for:
  - `download`
  - `registry`
  - `install.sh`
  - package directories
  - lock files
  - state files
- If the binary imports `system` or shell paths exist, trace the command-building path first.

### Secrets and credentials

- High-signal candidates:
  - API keys with provider-specific formats
  - JWTs
  - Basic or Bearer tokens on the same line
  - DSNs
  - embedded private keys
- Low-signal noise:
  - library auth templates such as `Authorization: Bearer %s`
  - documentation URLs
  - test/example hosts

## What to Persist

For each scan, keep:

- raw `strings`
- `rabin2 -zz`
- `readelf -d`
- `objdump -T`
- normalized `report.json`

These artifacts are enough to reopen the case later in Ghidra/radare2 without
rerunning the whole triage.
