from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

import yaml

from scanner_core.paths import CODEX_AGENTS_ROOT, CONFIG_DIR, PLATFORM_LOCAL_CONFIG_PATH, SKILLS_ROOT
from scanner_core.settings import DEFAULT_PLATFORM_CONFIG


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _validate_document(kind: str, content: str) -> None:
    if kind == "yaml":
        yaml.safe_load(content or "{}")
        return
    if kind == "toml":
        tomllib.loads(content)
        return
    if kind == "markdown":
        if not isinstance(content, str):
            raise ValueError("markdown_must_be_text")
        return
    raise ValueError(f"unsupported_document_kind:{kind}")


def read_named_config(name: str) -> dict[str, Any]:
    mapping = {
        "scanner": (CONFIG_DIR / "scanner.local.yaml", "yaml"),
        "mobsf": (CONFIG_DIR / "mobsf.local.yaml", "yaml"),
        "platform": (PLATFORM_LOCAL_CONFIG_PATH, "yaml"),
    }
    if name not in mapping:
        raise ValueError("unknown_config_document")
    path, kind = mapping[name]
    return {"name": name, "path": str(path), "kind": kind, "content": _read_text(path)}


def write_named_config(name: str, content: str) -> dict[str, Any]:
    document = read_named_config(name)
    _validate_document(document["kind"], content)
    path = Path(document["path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return read_named_config(name)


def read_tools_document() -> dict[str, Any]:
    document = read_named_config("platform")
    parsed = yaml.safe_load(document["content"] or "{}") or {}
    return {
        "path": document["path"],
        "kind": "yaml",
        "content": yaml.safe_dump({"tools": parsed.get("tools", {})}, sort_keys=False, allow_unicode=False),
    }


def write_tools_document(content: str) -> dict[str, Any]:
    _validate_document("yaml", content)
    tools_payload = yaml.safe_load(content or "{}") or {}
    if not isinstance(tools_payload, dict):
        raise ValueError("tools_document_must_be_mapping")
    platform = yaml.safe_load(read_named_config("platform")["content"] or "{}") or {}
    platform["tools"] = tools_payload.get("tools", {})
    write_named_config("platform", yaml.safe_dump(platform, sort_keys=False, allow_unicode=False))
    return read_tools_document()


def set_external_tool_enabled(name: str, enabled: bool) -> dict[str, Any]:
    known_tools = set((DEFAULT_PLATFORM_CONFIG.get("tools", {}).get("external", {}) or {}).keys())
    if name not in known_tools:
        raise ValueError("unknown_external_tool")
    platform = yaml.safe_load(read_named_config("platform")["content"] or "{}") or {}
    tools = platform.setdefault("tools", {})
    external = tools.setdefault("external", {})
    item = external.get(name, {})
    if not isinstance(item, dict):
        item = {}
    item["enabled"] = bool(enabled)
    external[name] = item
    write_named_config("platform", yaml.safe_dump(platform, sort_keys=False, allow_unicode=False))
    return {"name": name, "enabled": bool(enabled)}


def list_skills() -> list[dict[str, Any]]:
    skills: list[dict[str, Any]] = []
    for skill_dir in sorted(path for path in SKILLS_ROOT.iterdir() if path.is_dir()):
        skill_md = skill_dir / "SKILL.md"
        if not skill_md.exists():
            continue
        content = _read_text(skill_md)
        description = ""
        if content.startswith("---"):
            lines = content.splitlines()
            for line in lines[1:10]:
                if line.startswith("description:"):
                    description = line.split(":", 1)[1].strip()
                    break
        references = sorted(
            str(path.relative_to(skill_dir))
            for path in (skill_dir / "references").rglob("*")
            if path.is_file()
        ) if (skill_dir / "references").exists() else []
        skills.append(
            {
                "name": skill_dir.name,
                "path": str(skill_md),
                "description": description,
                "references": references,
            }
        )
    return skills


def read_skill(name: str) -> dict[str, Any]:
    skill_dir = SKILLS_ROOT / name
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        raise FileNotFoundError(f"skill_not_found:{name}")
    references: dict[str, str] = {}
    refs_dir = skill_dir / "references"
    if refs_dir.exists():
        for path in sorted(refs_dir.rglob("*")):
            if path.is_file():
                references[str(path.relative_to(skill_dir))] = _read_text(path)
    return {
        "name": name,
        "skill_md_path": str(skill_md),
        "skill_md": _read_text(skill_md),
        "references": references,
    }


def write_skill(name: str, *, skill_md: str, references: dict[str, str]) -> dict[str, Any]:
    _validate_document("markdown", skill_md)
    skill_dir = SKILLS_ROOT / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(skill_md, encoding="utf-8")
    refs_dir = skill_dir / "references"
    refs_dir.mkdir(parents=True, exist_ok=True)
    existing = {path for path in refs_dir.rglob("*") if path.is_file()}
    written: set[Path] = set()
    for relative_path, content in references.items():
        target = skill_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written.add(target)
    for path in existing - written:
        path.unlink()
    return read_skill(name)


def list_project_agents() -> list[dict[str, str]]:
    return [
        {"name": path.stem, "path": str(path)}
        for path in sorted(CODEX_AGENTS_ROOT.glob("*.toml"))
    ]
