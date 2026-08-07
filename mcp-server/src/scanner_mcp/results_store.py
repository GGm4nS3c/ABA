from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from scanner_mcp.config import (
    load_scanner_config,
    normalize_artifact_type,
    project_dir_name,
    result_type_dir_name,
)

ROOT_LEVEL_PERSISTED_FILES = {
    "README.md",
    "analysis.json",
    "analysis.md",
    "persisted-path-map.json",
    "report.json",
    "run.log",
}
READABLE_ROOT = Path("readable")
SCRIPT_RESULTS_ROOT = Path("script-results")
SCRIPT_TOOL_OUTPUTS_ROOT = SCRIPT_RESULTS_ROOT / "tool-outputs"
ANDROID_ROOTFS_PREFIXES: tuple[tuple[Path, Path], ...] = (
    (Path("android-ota/mnt/system/system"), READABLE_ROOT / "rootfs/system"),
    (Path("android-ota/mnt/vendor"), READABLE_ROOT / "rootfs/vendor"),
    (Path("android-ota/mnt/product"), READABLE_ROOT / "rootfs/product"),
    (Path("android-ota/mnt/system_ext"), READABLE_ROOT / "rootfs/system_ext"),
    (Path("android-ota/mnt/system_dlkm"), READABLE_ROOT / "rootfs/system_dlkm"),
    (Path("android-ota/mnt/vendor_dlkm"), READABLE_ROOT / "rootfs/vendor_dlkm"),
    (Path("android-ota/mnt/odm"), READABLE_ROOT / "rootfs/odm"),
    (Path("android-ota/mnt/odm_dlkm"), READABLE_ROOT / "rootfs/odm_dlkm"),
    (Path("android-ota/mnt/odm_ext"), READABLE_ROOT / "rootfs/odm_ext"),
    (Path("android-ota/mnt/oem"), READABLE_ROOT / "rootfs/oem"),
    (Path("android-ota/mnt/root"), READABLE_ROOT / "rootfs"),
)
ROOTFS_MARKERS = {
    "bin",
    "etc",
    "home",
    "lib",
    "lib64",
    "opt",
    "root",
    "sbin",
    "srv",
    "usr",
    "var",
}


def sanitize_artifact_name(name: str | None, fallback: str = "unknown-artifact") -> str:
    value = (name or "").strip()
    if not value:
        value = fallback
    sanitized = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value)
    sanitized = sanitized.strip("-")
    return sanitized or fallback


def annotate_report_metadata(
    report: dict[str, Any],
    *,
    project_name: str,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config = config or load_scanner_config()["config"]
    artifact = report.setdefault("artifact", {})
    artifact_type = normalize_artifact_type(
        artifact.get("type"),
        fallback=Path(str(artifact.get("path") or "artifact")).suffix.lower().lstrip(".") or "artifact",
    )
    artifact_name = sanitize_artifact_name(
        artifact.get("app_name") or Path(str(artifact.get("path") or "artifact")).stem,
        fallback="artifact",
    )
    results_root = Path(str(config["results_root"])).expanduser()
    artifact["type"] = artifact_type
    artifact["project_name"] = project_name
    artifact["result_type_dir"] = result_type_dir_name(artifact_type, config)
    artifact["results_root"] = str(results_root)
    artifact["artifact_name"] = artifact_name
    return report


def write_persisted_readme(dest_dir: Path, report: dict[str, Any]) -> None:
    artifact = report.get("artifact", {})
    analysis = report.get("analysis", {})
    identity = analysis.get("identity", {})
    network = analysis.get("network_indicators", {})
    scan = report.get("scan", {})
    summary = report.get("summary", {})
    artifact_type = normalize_artifact_type(artifact.get("type"))
    source_label = "Source APK" if artifact_type == "apk" else "Source artifact"
    extra_lines = []
    if artifact_type == "apk":
        extra_lines.extend(
            [
                "- Contenido legible: readable/jadx/ y readable/apktool/ si estan disponibles",
                "- Resultados de scripts: script-results/tool-outputs/ si estan disponibles",
                f"- Vulnerabilities: {summary.get('vulnerabilities_count', 0)}",
            ]
        )
    elif artifact_type == "elf":
        extra_lines.extend(
            [
                "- Resultados de scripts: script-results/tool-outputs/ si estan disponibles",
                f"- IPs: {summary.get('ips_count', 0)}",
            ]
        )
    elif artifact_type == "firmware":
        extra_lines.extend(
            [
                "- Contenido legible: readable/rootfs/ si esta disponible",
                "- Resultados de scripts: script-results/tool-outputs/ si estan disponibles",
                f"- IPs: {summary.get('ips_count', 0)}",
                f"- Embedded ELFs analyzed: {summary.get('embedded_elfs_analyzed', 0)}",
            ]
        )
    elif artifact_type in {"msix", "appx", "msixbundle", "appxbundle"}:
        package_summary = summary.get("windows_package", {}) or {}
        extra_lines.extend(
            [
                "- Contenido legible: readable/materialized/",
                "- Análisis del paquete: script-results/tool-outputs/windows-package/analysis.json",
                f"- Manifiestos: {package_summary.get('manifest_count', 0)}",
                f"- Capabilities: {package_summary.get('capabilities_count', 0)}",
                f"- Binarios PE: {package_summary.get('pe_count', 0)}",
                f"- Full trust solicitado: {bool(package_summary.get('full_trust_requested'))}",
            ]
        )
    readme = dest_dir / "README.md"
    readme.write_text(
        "\n".join(
            [
                f"# Scan artifacts for {artifact.get('app_name') or artifact.get('artifact_name') or 'artifact'}",
                "",
                f"- Project: {artifact.get('project_name', 'unknown')}",
                f"- Results root: {artifact.get('results_root', 'unknown')}",
                f"- Result type dir: {artifact.get('result_type_dir', 'unknown')}",
                f"- {source_label}: {artifact.get('path', 'unknown')}",
                f"- Package: {artifact.get('package', 'unknown')}",
                f"- Run ID: {report.get('run_id') or scan.get('run_id', 'unknown')}",
                f"- Status: {scan.get('status', 'unknown')}",
                "- Report: report.json",
                f"- Analysis JSON: {report.get('artifacts', {}).get('analysis_json_path', 'analysis.json')}",
                f"- Analysis Markdown: {report.get('artifacts', {}).get('analysis_md_path', 'analysis.md')}",
                "- Flujo legible: readable/",
                "- Flujo de scripts: script-results/",
                "- Flujo de IA: ai-results/",
                f"- Candidate secrets: {summary.get('candidate_secrets_count', 0)}",
                f"- Identity: {identity.get('label', 'unknown')} ({identity.get('classification', 'unknown')}, confidence={identity.get('confidence', 'low')})",
                f"- Top domains: {', '.join(item.get('value', '') for item in network.get('domains', [])[:3]) or 'none'}",
                f"- Top endpoints: {', '.join(item.get('value', '') for item in (network.get('endpoints', []) or network.get('api_endpoints', []))[:3]) or 'none'}",
                *extra_lines,
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def _is_relative_to(path: Path, other: Path) -> bool:
    try:
        path.relative_to(other)
        return True
    except ValueError:
        return False


def _copy_entry(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.is_symlink():
        if destination.exists() or destination.is_symlink():
            if destination.is_dir() and not destination.is_symlink():
                shutil.rmtree(destination)
            else:
                destination.unlink()
        destination.symlink_to(os.readlink(source))
        return
    shutil.copy2(source, destination)


def _discover_generic_rootfs_candidates(run_dir: Path, *, excluded_prefixes: list[Path]) -> list[tuple[Path, Path]]:
    candidates: list[tuple[tuple[int, int, str], Path]] = []
    for directory in sorted(
        (path for path in run_dir.rglob("*") if path.is_dir()),
        key=lambda item: (len(item.relative_to(run_dir).parts), str(item)),
    ):
        if any(_is_relative_to(directory, prefix) for prefix in excluded_prefixes):
            continue
        try:
            child_dirs = {child.name for child in directory.iterdir() if child.is_dir()}
        except OSError:
            continue
        marker_count = len(child_dirs & ROOTFS_MARKERS)
        if marker_count < 2:
            continue
        depth = len(directory.relative_to(run_dir).parts)
        candidates.append(((-marker_count, depth, str(directory)), directory))
    if not candidates:
        return []

    selected: list[Path] = []
    for _, candidate in sorted(candidates, key=lambda item: item[0]):
        if any(_is_relative_to(candidate, existing) for existing in selected):
            continue
        selected.append(candidate)

    mappings: list[tuple[Path, Path]] = []
    for index, candidate in enumerate(selected):
        if index == 0:
            destination = READABLE_ROOT / "rootfs"
        else:
            destination = READABLE_ROOT / "rootfs-mounts" / candidate.name
        mappings.append((candidate, destination))
    return mappings


def _build_persist_prefixes(run_dir: Path, artifact_type: str) -> list[tuple[Path, Path]]:
    prefixes: list[tuple[Path, Path]] = []
    if artifact_type == "firmware":
        for source_relative, destination_relative in ANDROID_ROOTFS_PREFIXES:
            source = run_dir / source_relative
            if source.exists():
                prefixes.append((source, destination_relative))
        prefixes.extend(
            _discover_generic_rootfs_candidates(run_dir, excluded_prefixes=[prefix for prefix, _ in prefixes])
        )
    prefixes.sort(key=lambda item: len(item[0].parts), reverse=True)
    return prefixes


def _target_relative_path(
    run_dir: Path,
    source: Path,
    *,
    artifact_type: str,
    prefixes: list[tuple[Path, Path]],
) -> Path:
    if source == run_dir:
        return Path(".")
    relative = source.relative_to(run_dir)
    if len(relative.parts) == 1 and relative.name in ROOT_LEVEL_PERSISTED_FILES:
        return relative
    if artifact_type == "apk":
        if relative.parts and relative.parts[0] in {"jadx", "apktool"}:
            return READABLE_ROOT / relative
        return SCRIPT_TOOL_OUTPUTS_ROOT / relative
    if artifact_type != "firmware":
        return SCRIPT_TOOL_OUTPUTS_ROOT / relative
    for prefix, destination_prefix in prefixes:
        if _is_relative_to(source, prefix):
            suffix = source.relative_to(prefix)
            return destination_prefix / suffix
    return SCRIPT_TOOL_OUTPUTS_ROOT / relative


def _build_persisted_path_map(run_dir: Path, dest_dir: Path, artifact_type: str) -> dict[str, str]:
    prefixes = _build_persist_prefixes(run_dir, artifact_type)
    path_map: dict[str, str] = {str(run_dir): str(dest_dir)}

    directories = sorted(
        (path for path in run_dir.rglob("*") if path.is_dir()),
        key=lambda item: (len(item.relative_to(run_dir).parts), str(item)),
    )
    for directory in directories:
        path_map[str(directory)] = str(dest_dir / _target_relative_path(run_dir, directory, artifact_type=artifact_type, prefixes=prefixes))

    files = sorted((path for path in run_dir.rglob("*") if path.is_file() or path.is_symlink()), key=str)
    for file_path in files:
        path_map[str(file_path)] = str(dest_dir / _target_relative_path(run_dir, file_path, artifact_type=artifact_type, prefixes=prefixes))
    return path_map


def build_persisted_path_map(run_dir: Path, dest_dir: Path, artifact_type: str) -> dict[str, str]:
    return _build_persisted_path_map(run_dir, dest_dir, artifact_type)


def _persist_with_path_map(run_dir: Path, dest_dir: Path, artifact_type: str) -> dict[str, str]:
    path_map = _build_persisted_path_map(run_dir, dest_dir, artifact_type)
    for source_str, destination_str in sorted(path_map.items(), key=lambda item: (len(Path(item[0]).parts), item[0])):
        source = Path(source_str)
        destination = Path(destination_str)
        if source == run_dir:
            destination.mkdir(parents=True, exist_ok=True)
            continue
        if source.is_dir():
            destination.mkdir(parents=True, exist_ok=True)
            continue
        if source.is_file() or source.is_symlink():
            _copy_entry(source, destination)

    path_map_path = dest_dir / "persisted-path-map.json"
    path_map_path.write_text(json.dumps(path_map, indent=2, ensure_ascii=True), encoding="utf-8")
    return {
        "persisted_dir": str(dest_dir),
        "persisted_report_path": str(dest_dir / "report.json"),
        "persisted_path_map_path": str(path_map_path),
    }


def persist_run_artifacts(
    run_dir: Path,
    report: dict[str, Any],
    *,
    config: dict[str, Any] | None = None,
    artifacts_root: Path | None = None,
) -> dict[str, str]:
    config = config or load_scanner_config()["config"]
    artifact = report.setdefault("artifact", {})
    project_name = str(artifact.get("project_name") or "").strip()
    if not project_name:
        raise ValueError("project_name_required")

    artifact_name = sanitize_artifact_name(
        artifact.get("artifact_name")
        or artifact.get("app_name")
        or Path(str(artifact.get("path") or "artifact")).stem,
        fallback="artifact",
    )
    artifact_type = normalize_artifact_type(
        artifact.get("type"),
        fallback=Path(str(artifact.get("path") or "artifact")).suffix.lower().lstrip(".") or "artifact",
    )

    results_root = artifacts_root or Path(str(config["results_root"])).expanduser()
    results_root.mkdir(parents=True, exist_ok=True)
    dest_dir = (
        results_root
        / project_dir_name(project_name, config)
        / result_type_dir_name(artifact_type, config)
        / artifact_name
    )
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    persisted = _persist_with_path_map(run_dir, dest_dir, artifact_type)
    write_persisted_readme(dest_dir, report)
    return persisted
