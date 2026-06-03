from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(os.environ.get("SCANNER_REPO_ROOT") or Path(__file__).resolve().parents[4]).expanduser().resolve()
MCP_SRC_ROOT = REPO_ROOT / "mcp-server" / "src"
CONFIG_DIR = Path(os.environ.get("SCANNER_CONFIG_DIR") or REPO_ROOT / "config").expanduser().resolve()
PLATFORM_EXAMPLE_CONFIG_PATH = CONFIG_DIR / "platform.example.yaml"
PLATFORM_LOCAL_CONFIG_PATH = CONFIG_DIR / "platform.local.yaml"
SKILLS_ROOT = REPO_ROOT / ".agents" / "skills"
CODEX_AGENTS_ROOT = REPO_ROOT / ".codex" / "agents"
TOOLS_BIN_DIR = Path(os.environ.get("SCANNER_TOOLS_DIR") or REPO_ROOT / "tools" / "bin").expanduser().resolve()
RESULTS_ROOT = Path(os.environ.get("SCANNER_RESULTS_ROOT") or Path.home() / "aba-scanner-data" / "results").expanduser()
