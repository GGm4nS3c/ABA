"""ELF and PE-oriented lane entrypoints."""

from scanner_mcp.server import binary_smoke_test, elf_static_analysis

__all__ = ["binary_smoke_test", "elf_static_analysis"]
