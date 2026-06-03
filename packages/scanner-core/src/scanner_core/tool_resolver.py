from __future__ import annotations

import contextlib
import os
import shutil
from pathlib import Path
from typing import Any, Iterator

from scanner_core.settings import load_platform_config


def _runtime_config(config: dict[str, Any] | None = None) -> dict[str, Any]:
    return config or load_platform_config()["config"]


def _expand_path(value: str | None) -> Path | None:
    if not value:
        return None
    return Path(os.path.expandvars(value)).expanduser()


def configured_tool_paths(config: dict[str, Any] | None = None) -> dict[str, str]:
    runtime = _runtime_config(config)
    raw_paths = runtime.get("tools", {}).get("paths", {}) or {}
    resolved: dict[str, str] = {}
    for name, value in raw_paths.items():
        path = _expand_path(str(value))
        if path:
            resolved[str(name)] = str(path)
    return resolved


def _tool_search_path(config: dict[str, Any] | None = None, *, base_env: dict[str, str] | None = None) -> str:
    runtime = _runtime_config(config)
    env = base_env or os.environ
    path_entries: list[str] = []
    seen: set[str] = set()

    def add(entry: str | None) -> None:
        if not entry:
            return
        normalized = str(Path(entry).expanduser())
        if normalized in {".", ""}:
            return
        if normalized in seen:
            return
        seen.add(normalized)
        path_entries.append(normalized)

    for resolved_path in configured_tool_paths(runtime).values():
        add(str(Path(resolved_path).parent))

    codex_command = str(runtime.get("codex", {}).get("command") or "").strip()
    codex_path = _expand_path(codex_command)
    if codex_path and codex_path.parent != codex_path:
        add(str(codex_path.parent))

    for entry in str(env.get("PATH") or "").split(os.pathsep):
        add(entry)

    return os.pathsep.join(path_entries)


def build_runtime_env(config: dict[str, Any] | None = None, *, base_env: dict[str, str] | None = None) -> dict[str, str]:
    runtime = _runtime_config(config)
    env = dict(base_env or os.environ)
    env["PATH"] = _tool_search_path(runtime, base_env=env)
    return env


def resolve_tool(name: str, config: dict[str, Any] | None = None) -> dict[str, Any]:
    runtime = _runtime_config(config)
    configured_path = configured_tool_paths(runtime).get(name)
    if configured_path:
        path = Path(configured_path)
        available = path.exists() and os.access(path, os.X_OK)
        return {
            "name": name,
            "available": available,
            "resolved_path": str(path) if available else None,
            "configured_path": str(path),
            "resolution": "configured_path" if available else "configured_path_missing",
        }

    resolved = shutil.which(name, path=_tool_search_path(runtime))
    return {
        "name": name,
        "available": resolved is not None,
        "resolved_path": resolved,
        "configured_path": None,
        "resolution": "path" if resolved else "missing",
    }


def resolve_command(command: str, config: dict[str, Any] | None = None) -> dict[str, Any]:
    runtime = _runtime_config(config)
    if "/" in command:
        path = _expand_path(command)
        exists = bool(path and path.exists() and os.access(path, os.X_OK))
        return {
            "command": command,
            "available": exists,
            "resolved_path": str(path) if exists and path else None,
            "resolution": "configured_path" if exists else "configured_path_missing",
        }

    tool = resolve_tool(command, runtime)
    return {
        "command": command,
        "available": tool["available"],
        "resolved_path": tool["resolved_path"],
        "resolution": tool["resolution"],
    }


@contextlib.contextmanager
def scoped_runtime_env(config: dict[str, Any] | None = None) -> Iterator[dict[str, str]]:
    original_path = os.environ.get("PATH")
    env = build_runtime_env(config)
    os.environ["PATH"] = env["PATH"]
    try:
        yield env
    finally:
        if original_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = original_path
