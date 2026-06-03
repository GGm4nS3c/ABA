"""Firmware lane entrypoints."""

from scanner_mcp.server import firmware_smoke_test, firmware_static_analysis

__all__ = ["firmware_smoke_test", "firmware_static_analysis"]
