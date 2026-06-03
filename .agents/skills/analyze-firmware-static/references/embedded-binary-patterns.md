# Embedded Binary Patterns Reference

- Static reversing playbook: `binary-analysis-patterns.md`
- Human lane summary: `../../../../docs/lanes/elf.md`

Use these patterns when:

- the firmware lane surfaces stripped ELF binaries
- strings alone are insufficient to explain a host, URL, endpoint or secret
- you need to pivot into `readelf`, `objdump`, `rabin2` or Ghidra/radare2

Prefer starting from:

- recovered strings
- network-related imports
- crypto-related imports
- config parser strings
- file paths and update/install markers
