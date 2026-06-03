"""Shared secret-detection helpers exposed through a lane-oriented path."""

from scanner_mcp.server import SECRET_PATTERNS, _merge_candidate_secret_findings

__all__ = ["SECRET_PATTERNS", "_merge_candidate_secret_findings"]
