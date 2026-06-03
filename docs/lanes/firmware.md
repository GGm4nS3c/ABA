# Firmware Lane

- Entry tools: `firmware_smoke_test`, `firmware_static_analysis`
- Required input: `blob_path`, `project_name`
- Focus: static extraction of domains, hostnames, IPs, URLs, templated endpoints, embedded secrets and embedded ELF findings

## Main components

- container resolution for `zip` and `tar`
- `unblob`
- text/config IOC extraction
- PEM private key detection
- embedded ELF discovery and triage through the ELF lane
- APK/APEX inventory for Android-based firmware
- SBOM/vulnerability enrichment with `syft`/`grype` when enabled

## Notes

- firmware `.zip` or `.tar` packages still persist under `Firmware_Results`
- the final result type is derived from normalized artifact type, not the outer container extension
- embedded APK/binary review can be launched manually from Results
- `enable_intelligence` is optional and disabled per job unless requested
