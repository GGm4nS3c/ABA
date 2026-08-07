from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any

import yaml

SCANNER_ROOT = Path(os.environ.get("SCANNER_REPO_ROOT") or Path(__file__).resolve().parents[3]).expanduser().resolve()
SCANNER_CONFIG_DIR = Path(os.environ.get("SCANNER_CONFIG_DIR") or SCANNER_ROOT / "config").expanduser().resolve()
SCANNER_LOCAL_CONFIG_PATH = SCANNER_CONFIG_DIR / "scanner.local.yaml"
SCANNER_EXAMPLE_CONFIG_PATH = SCANNER_CONFIG_DIR / "scanner.example.yaml"
PLATFORM_LOCAL_CONFIG_PATH = SCANNER_CONFIG_DIR / "platform.local.yaml"
PLATFORM_EXAMPLE_CONFIG_PATH = SCANNER_CONFIG_DIR / "platform.example.yaml"
SCANNER_RESULTS_ROOT = Path(os.environ.get("SCANNER_RESULTS_ROOT") or Path.home() / "aba-scanner-data" / "results").expanduser()
SCANNER_TOOLS_DIR = Path(os.environ.get("SCANNER_TOOLS_DIR") or SCANNER_ROOT / "tools" / "bin").expanduser().resolve()

DEFAULT_SCANNER_CONFIG: dict[str, Any] = {
    "results_root": "${SCANNER_RESULTS_ROOT}",
    "project_prefix": "Project_",
    "result_type_dirs": {
        "aab": "AAB_Results",
        "apk": "APK_Results",
        "bin": "BIN_Results",
        "dll": "DLL_Results",
        "elf": "ELF_Results",
        "exe": "EXE_Results",
        "firmware": "Firmware_Results",
        "img": "IMG_Results",
        "ipa": "IPA_Results",
        "msi": "MSI_Results",
        "msix": "MSIX_Results",
        "appx": "APPX_Results",
        "msixbundle": "MSIXBundle_Results",
        "appxbundle": "APPXBundle_Results",
        "so": "SO_Results",
    },
    "supported_extensions": {
        "apk_smoke_test": [".apk"],
        "apk_static_analysis": [".apk"],
        "binary_smoke_test": [".exe", ".dll", ".msi", ".msix", ".appx", ".msixbundle", ".appxbundle"],
        "elf_static_analysis": [".axf", ".bin", ".elf", ".ko", ".out", ".so"],
        "firmware_smoke_test": [".bin", ".fw", ".img", ".tar", ".tar.gz", ".tgz", ".zip"],
        "firmware_static_analysis": [".bin", ".fw", ".img", ".tar", ".tar.gz", ".tgz", ".zip"],
        "mobsf_static_analysis": [".apk"],
    },
}

DEFAULT_PLATFORM_EMBEDDED_APK_REVIEW: dict[str, Any] = {
    "enabled": True,
    "exclude_default_android": True,
    "default_scope": "aosp_plus_google_base",
    "show_excluded_in_ui": True,
    "aosp_core_packages": [
        "android",
        "com.android.calendar",
        "com.android.camera",
        "com.android.camera2",
        "com.android.cellbroadcastreceiver",
        "com.android.contacts",
        "com.android.documentsui",
        "com.android.externalstorage",
        "com.android.gallery3d",
        "com.android.inputmethod.latin",
        "com.android.launcher3",
        "com.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.android.printspooler",
        "com.android.settings",
        "com.android.systemui",
        "com.android.traceur",
        "com.android.wallpaperpicker",
    ],
    "aosp_core_prefixes": [
        "com.android.",
        "com.android.providers.",
    ],
    "google_base_packages": [
        "com.android.vending",
        "com.google.android.configupdater",
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.google.android.gsf.login",
        "com.google.android.partnersetup",
        "com.google.android.syncadapters.calendar",
        "com.google.android.syncadapters.contacts",
        "com.google.android.webview",
    ],
    "google_base_prefixes": [
        "com.google.",
    ],
    "third_party_base_packages": [],
    "third_party_base_prefixes": [
        "com.amazon.",
        "com.netflix.",
    ],
    "platform_base_packages": [
        "com.dolby.android.audio.service",
        "com.droidlogic",
        "com.droidlogic.mictoggle",
        "com.droidlogic.tv.settings",
    ],
    "platform_base_prefixes": [],
    "resource_overlay_path_markers": [
        "/overlay/",
    ],
    "resource_overlay_package_markers": [
        ".overlay",
        ".resoverlay",
        "_rro",
        "-rro",
    ],
    "demo_package_markers": [
        ".demo",
        "sample",
    ],
}

DEFAULT_PLATFORM_SECRET_SCAN: dict[str, Any] = {
    "mode": "exhaustive",
    "chunk_size": 1048576,
    "max_binary_strings_bytes": 33554432,
    "max_binary_strings": 100000,
    "max_container_depth": 2,
    "enable_specialized_parsers": True,
}

DEFAULT_PLATFORM_MATERIALIZATION: dict[str, Any] = {
    "max_depth": 2,
    "max_file_size": 33554432,
    "max_total_bytes": 268435456,
    "enabled_container_types": ["zip", "tar", "msi", "cab"],
}

DEFAULT_PLATFORM_INTELLIGENCE: dict[str, Any] = {
    "enabled": True,
    "execution_policy": "conditional",
    "validation_mode": "semantic_offline",
    "max_observables_per_category": 24,
    "max_payload_bytes_per_agent": 65536,
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(merged.get(key), dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _env_defaults() -> dict[str, str]:
    return {
        "SCANNER_REPO_ROOT": str(SCANNER_ROOT),
        "SCANNER_RESULTS_ROOT": str(SCANNER_RESULTS_ROOT),
        "SCANNER_CONFIG_DIR": str(SCANNER_CONFIG_DIR),
        "SCANNER_TOOLS_DIR": str(SCANNER_TOOLS_DIR),
    }


_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_config_vars(value: Any, env: dict[str, str] | None = None) -> Any:
    env = env or _env_defaults()
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            return os.environ.get(name) or env.get(name) or match.group(0)

        return _ENV_PATTERN.sub(replace, value)
    if isinstance(value, list):
        return [_expand_config_vars(item, env) for item in value]
    if isinstance(value, dict):
        return {key: _expand_config_vars(item, env) for key, item in value.items()}
    return value


def _sanitize_name(value: str | None, fallback: str = "unknown") -> str:
    raw = (value or "").strip()
    if not raw:
        raw = fallback
    sanitized = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in raw)
    sanitized = sanitized.strip("-")
    return sanitized or fallback


def load_scanner_config(config_path: Path | None = None) -> dict[str, Any]:
    config_path = config_path or SCANNER_LOCAL_CONFIG_PATH
    errors: list[str] = []
    raw: dict[str, Any] = {}

    if config_path.exists():
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            parsed = {}
            errors.append(f"invalid_yaml: {exc}")
        if not isinstance(parsed, dict):
            errors.append("config_root_must_be_mapping")
        else:
            raw = parsed

    config = _expand_config_vars(_deep_merge(DEFAULT_SCANNER_CONFIG, raw))
    results_root = str(config.get("results_root") or "").strip()
    if not results_root:
        errors.append("results_root_required")
        results_root = str(_expand_config_vars(DEFAULT_SCANNER_CONFIG["results_root"]))
    config["results_root"] = str(Path(results_root).expanduser())

    prefix = str(config.get("project_prefix") or "").strip()
    if not prefix:
        errors.append("project_prefix_required")
        prefix = str(DEFAULT_SCANNER_CONFIG["project_prefix"])
    config["project_prefix"] = prefix

    result_type_dirs = config.get("result_type_dirs", {})
    if not isinstance(result_type_dirs, dict):
        errors.append("result_type_dirs_must_be_mapping")
        result_type_dirs = copy.deepcopy(DEFAULT_SCANNER_CONFIG["result_type_dirs"])
    config["result_type_dirs"] = {
        _sanitize_name(str(key).lower(), fallback="artifact"): _sanitize_name(str(value), fallback="Artifact_Results")
        for key, value in result_type_dirs.items()
    }

    supported_extensions = config.get("supported_extensions", {})
    if not isinstance(supported_extensions, dict):
        errors.append("supported_extensions_must_be_mapping")
        supported_extensions = copy.deepcopy(DEFAULT_SCANNER_CONFIG["supported_extensions"])
    normalized_extensions: dict[str, list[str]] = {}
    for lane_name, values in supported_extensions.items():
        if not isinstance(values, list):
            errors.append(f"supported_extensions[{lane_name}]_must_be_list")
            continue
        normalized_extensions[str(lane_name)] = [
            value.lower() if str(value).startswith(".") else f".{str(value).lower()}"
            for value in values
            if str(value).strip()
        ]
    for lane_name, defaults in DEFAULT_SCANNER_CONFIG["supported_extensions"].items():
        normalized_extensions.setdefault(lane_name, list(defaults))
    config["supported_extensions"] = normalized_extensions

    return {
        "ok": not errors,
        "exists": config_path.exists(),
        "path": str(config_path),
        "config": config,
        "errors": errors,
    }


def load_platform_embedded_apk_review_config(config_path: Path | None = None) -> dict[str, Any]:
    config_path = config_path or PLATFORM_LOCAL_CONFIG_PATH
    errors: list[str] = []
    raw: dict[str, Any] = {}

    if config_path.exists():
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            parsed = {}
            errors.append(f"invalid_yaml: {exc}")
        if not isinstance(parsed, dict):
            errors.append("config_root_must_be_mapping")
        else:
            raw = _expand_config_vars(parsed)

    firmware_config = raw.get("firmware", {}) if isinstance(raw.get("firmware", {}), dict) else {}
    override = firmware_config.get("embedded_apk_review", {})
    if override and not isinstance(override, dict):
        errors.append("firmware.embedded_apk_review_must_be_mapping")
        override = {}
    config = _deep_merge(DEFAULT_PLATFORM_EMBEDDED_APK_REVIEW, override if isinstance(override, dict) else {})
    for list_key in (
        "aosp_core_packages",
        "aosp_core_prefixes",
        "google_base_packages",
        "google_base_prefixes",
        "third_party_base_packages",
        "third_party_base_prefixes",
        "platform_base_packages",
        "platform_base_prefixes",
        "resource_overlay_path_markers",
        "resource_overlay_package_markers",
        "demo_package_markers",
    ):
        values = config.get(list_key, [])
        if not isinstance(values, list):
            errors.append(f"embedded_apk_review.{list_key}_must_be_list")
            values = list(DEFAULT_PLATFORM_EMBEDDED_APK_REVIEW[list_key])
        config[list_key] = [str(value).strip() for value in values if str(value).strip()]
    config["enabled"] = bool(config.get("enabled", True))
    config["exclude_default_android"] = bool(config.get("exclude_default_android", True))
    config["show_excluded_in_ui"] = bool(config.get("show_excluded_in_ui", True))
    config["default_scope"] = str(config.get("default_scope") or "aosp_plus_google_base")

    return {
        "ok": not errors,
        "exists": config_path.exists(),
        "path": str(config_path),
        "config": config,
        "errors": errors,
        "example_path": str(PLATFORM_EXAMPLE_CONFIG_PATH),
    }


def load_platform_secret_scan_config(config_path: Path | None = None) -> dict[str, Any]:
    config_path = config_path or PLATFORM_LOCAL_CONFIG_PATH
    errors: list[str] = []
    raw: dict[str, Any] = {}

    if config_path.exists():
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            parsed = {}
            errors.append(f"invalid_yaml: {exc}")
        if not isinstance(parsed, dict):
            errors.append("config_root_must_be_mapping")
        else:
            raw = _expand_config_vars(parsed)

    override = raw.get("secret_scan", {})
    if override and not isinstance(override, dict):
        errors.append("secret_scan_must_be_mapping")
        override = {}
    config = _deep_merge(DEFAULT_PLATFORM_SECRET_SCAN, override if isinstance(override, dict) else {})
    config["mode"] = str(config.get("mode") or "exhaustive").strip() or "exhaustive"
    config["chunk_size"] = max(65536, int(config.get("chunk_size") or DEFAULT_PLATFORM_SECRET_SCAN["chunk_size"]))
    config["max_binary_strings_bytes"] = max(
        config["chunk_size"],
        int(config.get("max_binary_strings_bytes") or DEFAULT_PLATFORM_SECRET_SCAN["max_binary_strings_bytes"]),
    )
    config["max_binary_strings"] = max(
        1000,
        int(config.get("max_binary_strings") or DEFAULT_PLATFORM_SECRET_SCAN["max_binary_strings"]),
    )
    config["max_container_depth"] = max(0, int(config.get("max_container_depth") or DEFAULT_PLATFORM_SECRET_SCAN["max_container_depth"]))
    config["enable_specialized_parsers"] = bool(config.get("enable_specialized_parsers", True))

    return {
        "ok": not errors,
        "exists": config_path.exists(),
        "path": str(config_path),
        "config": config,
        "errors": errors,
        "example_path": str(PLATFORM_EXAMPLE_CONFIG_PATH),
    }


def load_platform_materialization_config(config_path: Path | None = None) -> dict[str, Any]:
    config_path = config_path or PLATFORM_LOCAL_CONFIG_PATH
    errors: list[str] = []
    raw: dict[str, Any] = {}

    if config_path.exists():
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            parsed = {}
            errors.append(f"invalid_yaml: {exc}")
        if not isinstance(parsed, dict):
            errors.append("config_root_must_be_mapping")
        else:
            raw = _expand_config_vars(parsed)

    override = raw.get("materialization", {})
    if override and not isinstance(override, dict):
        errors.append("materialization_must_be_mapping")
        override = {}
    config = _deep_merge(DEFAULT_PLATFORM_MATERIALIZATION, override if isinstance(override, dict) else {})
    config["max_depth"] = max(0, int(config.get("max_depth") or DEFAULT_PLATFORM_MATERIALIZATION["max_depth"]))
    config["max_file_size"] = max(65536, int(config.get("max_file_size") or DEFAULT_PLATFORM_MATERIALIZATION["max_file_size"]))
    config["max_total_bytes"] = max(
        config["max_file_size"],
        int(config.get("max_total_bytes") or DEFAULT_PLATFORM_MATERIALIZATION["max_total_bytes"]),
    )
    container_types = config.get("enabled_container_types", [])
    if not isinstance(container_types, list):
        errors.append("materialization.enabled_container_types_must_be_list")
        container_types = list(DEFAULT_PLATFORM_MATERIALIZATION["enabled_container_types"])
    config["enabled_container_types"] = [str(item).strip().lower() for item in container_types if str(item).strip()]

    return {
        "ok": not errors,
        "exists": config_path.exists(),
        "path": str(config_path),
        "config": config,
        "errors": errors,
        "example_path": str(PLATFORM_EXAMPLE_CONFIG_PATH),
    }


def load_platform_intelligence_config(config_path: Path | None = None) -> dict[str, Any]:
    config_path = config_path or PLATFORM_LOCAL_CONFIG_PATH
    errors: list[str] = []
    raw: dict[str, Any] = {}

    if config_path.exists():
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            parsed = {}
            errors.append(f"invalid_yaml: {exc}")
        if not isinstance(parsed, dict):
            errors.append("config_root_must_be_mapping")
        else:
            raw = _expand_config_vars(parsed)

    override = raw.get("intelligence", {})
    if override and not isinstance(override, dict):
        errors.append("intelligence_must_be_mapping")
        override = {}
    config = _deep_merge(DEFAULT_PLATFORM_INTELLIGENCE, override if isinstance(override, dict) else {})
    config["enabled"] = bool(config.get("enabled", True))
    config["execution_policy"] = str(config.get("execution_policy") or "conditional").strip() or "conditional"
    config["validation_mode"] = str(config.get("validation_mode") or "semantic_offline").strip() or "semantic_offline"
    config["max_observables_per_category"] = max(
        1,
        int(config.get("max_observables_per_category") or DEFAULT_PLATFORM_INTELLIGENCE["max_observables_per_category"]),
    )
    config["max_payload_bytes_per_agent"] = max(
        4096,
        int(config.get("max_payload_bytes_per_agent") or DEFAULT_PLATFORM_INTELLIGENCE["max_payload_bytes_per_agent"]),
    )

    return {
        "ok": not errors,
        "exists": config_path.exists(),
        "path": str(config_path),
        "config": config,
        "errors": errors,
        "example_path": str(PLATFORM_EXAMPLE_CONFIG_PATH),
    }


def normalize_artifact_type(value: str | None, *, fallback: str = "artifact") -> str:
    candidate = str(value or "").strip().lower()
    if not candidate:
        return fallback
    alias_map = {
        "application": "apk",
        "binary": "bin",
        "pe": "exe",
        "shared-object": "so",
    }
    return alias_map.get(candidate, candidate)


def result_type_dir_name(artifact_type: str | None, config: dict[str, Any]) -> str:
    normalized = normalize_artifact_type(artifact_type)
    result_type_dirs = config.get("result_type_dirs", {})
    return str(result_type_dirs.get(normalized) or f"{normalized.upper()}_Results")


def project_dir_name(project_name: str, config: dict[str, Any]) -> str:
    sanitized = _sanitize_name(project_name, fallback="")
    if not sanitized:
        raise ValueError("project_name_required")
    prefix = str(config.get("project_prefix") or DEFAULT_SCANNER_CONFIG["project_prefix"])
    return f"{prefix}{sanitized}"


def supported_extensions_for_lane(lane_name: str, config: dict[str, Any]) -> list[str]:
    values = config.get("supported_extensions", {}).get(lane_name, [])
    return sorted({str(value).lower() for value in values})


def suffix_candidates(path: Path) -> list[str]:
    suffixes = [suffix.lower() for suffix in path.suffixes]
    candidates: list[str] = []
    for index in range(len(suffixes)):
        combined = "".join(suffixes[index:])
        if combined and combined not in candidates:
            candidates.append(combined)
    if path.suffix.lower() and path.suffix.lower() not in candidates:
        candidates.append(path.suffix.lower())
    return candidates


def validate_supported_extension(path: Path, lane_name: str, config: dict[str, Any]) -> None:
    supported = supported_extensions_for_lane(lane_name, config)
    if not supported:
        return
    candidates = suffix_candidates(path)
    if any(candidate in supported for candidate in candidates):
        return
    raise ValueError(
        f"unsupported_extension: lane={lane_name} file={path.name} "
        f"supported={', '.join(sorted(supported))}"
    )
