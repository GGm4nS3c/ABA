from __future__ import annotations

import sys
from pathlib import Path


def bootstrap_repo_paths() -> None:
    repo_root = Path(__file__).resolve().parents[4]
    extra_paths = [
        repo_root / "packages" / "scanner-core" / "src",
        repo_root / "apps" / "scanner-worker" / "src",
        repo_root / "mcp-server" / "src",
    ]
    for path in extra_paths:
        raw = str(path)
        if raw not in sys.path:
            sys.path.insert(0, raw)


bootstrap_repo_paths()
