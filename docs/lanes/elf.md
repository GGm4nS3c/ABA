# ELF Lane

- Entry tool: `elf_static_analysis`
- Required input: `sample_path`, `project_name`
- Focus: static extraction of IPs, domains, hostnames, endpoints and candidate secrets from Linux and embedded ELF binaries

## Main components

- `file`
- `readelf`
- `objdump`
- `rabin2`
- `strings`
- regex + decode pass

## Notes

- stripped binaries are still triaged for IOC extraction
- deeper reverse engineering is deferred to Ghidra or radare2 when needed
- endpoint reconstruction is conservative and should use nearby HTTP, WebSocket or MQTT context
