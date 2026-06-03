from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from scanner_core.paths import CODEX_AGENTS_ROOT, CONFIG_DIR, MCP_SRC_ROOT, SKILLS_ROOT
from scanner_core.settings import load_platform_config
from scanner_core.tool_resolver import build_runtime_env, configured_tool_paths, resolve_command, resolve_tool

if str(MCP_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_SRC_ROOT))

from scanner_mcp.mobsf import mobsf_healthcheck_data

FIRMWARE_TOOL_PHASE_HINTS = {
    "unblob": {"classification", "unblob"},
    "binwalk": {"classification", "binwalk", "binwalk_optional", "pivot"},
    "payload-dumper-go": {"payload_extract", "partition_inventory"},
    "simg2img": {"partition_inventory"},
    "fsck.erofs": {"filesystem_extract"},
    "debugfs": {"filesystem_extract"},
    "unpack_bootimg.py": {"boot_analysis"},
    "lz4": {"boot_analysis"},
    "cpio": {"boot_analysis"},
    "unzip": {"apk_apex_analysis"},
    "aapt": {"apk_apex_analysis"},
    "apkanalyzer": {"apk_apex_analysis"},
    "syft": {"sbom"},
    "grype": {"sbom"},
    "avbtool": {"payload_extract", "boot_analysis"},
    "openssl": {"text_iocs"},
    "strings": {"text_iocs"},
    "readelf": {"embedded_elf"},
    "objdump": {"embedded_elf"},
    "rabin2": {"embedded_elf"},
}
TOOL_GROUPS: dict[str, dict[str, Any]] = {
    "classification": {
        "label": "Clasificación y triage",
        "order": 1,
        "summary": "Herramientas para reconocer el artefacto, perfilarlo y disparar pivotes metodológicos.",
    },
    "extraction": {
        "label": "Extracción y desempaquetado",
        "order": 2,
        "summary": "Desmontan imágenes, payloads, contenedores y filesystem extraídos.",
    },
    "materialization": {
        "label": "Decompilación y materialización legible",
        "order": 3,
        "summary": "Transforman artefactos compilados en código, recursos o estructuras legibles.",
    },
    "inspection": {
        "label": "Lectura, parseo e inventario",
        "order": 4,
        "summary": "Leen metadata, inventarios y superficies relevantes sin reescribir el artefacto.",
    },
    "secrets_iocs": {
        "label": "Búsqueda de secretos e IOC",
        "order": 5,
        "summary": "Buscan secretos, endpoints, dominios, URLs y otros indicadores de interés.",
    },
    "binary_re": {
        "label": "Análisis de binarios y reversing",
        "order": 6,
        "summary": "Inspeccionan ELF y binarios compilados para reversing, strings y capacidades.",
    },
    "validation": {
        "label": "PKI y certificados",
        "order": 7,
        "summary": "Inspeccionan certificados, keystores y material PKI sin contactar hosts remotos.",
    },
    "sbom_vulns": {
        "label": "SBOM y vulnerabilidades",
        "order": 8,
        "summary": "Inventarían componentes y cruzan dependencias contra catálogos de vulnerabilidades.",
    },
    "uncategorized": {
        "label": "Sin clasificar",
        "order": 9,
        "summary": "Herramientas presentes en runtime sin clasificación específica todavía.",
    },
}
CAPABILITY_TAG_FAMILIES = {
    "analysis": "analysis_phase",
    "apk": "artifact_scope",
    "artifact_id": "inspection",
    "binary_inspection": "binary_re",
    "boot_images": "extraction",
    "certificates": "validation",
    "classification": "analysis_phase",
    "container_extract": "extraction",
    "cves": "vulnerability",
    "debugging": "analysis_phase",
    "decompilation": "materialization",
    "dex_to_java": "materialization",
    "elf_metadata": "binary_re",
    "endpoints": "iocs",
    "extraction": "extraction",
    "filesystem": "extraction",
    "firmware": "artifact_scope",
    "inventory": "inspection",
    "ioc_hunting": "iocs",
    "keystore": "validation",
    "manifest": "materialization",
    "materialization": "materialization",
    "mobile_static_analysis": "vulnerability",
    "partition_extract": "extraction",
    "partition_metadata": "inspection",
    "payload_extract": "extraction",
    "pivots": "analysis_phase",
    "pki": "validation",
    "resources": "materialization",
    "sbom": "vulnerability",
    "secrets": "iocs",
    "smali": "materialization",
    "static_hunting": "iocs",
    "strings": "binary_re",
    "text_extraction": "inspection",
    "unpack_assisted": "materialization",
    "urls": "iocs",
    "vbmeta": "inspection",
    "vulnerabilities": "vulnerability",
}
TOOL_PURPOSE_CATALOG: dict[str, dict[str, Any]] = {
    "file": {
        "group_key": "classification",
        "purpose_summary": "Clasifica el tipo real del archivo y entrega señal inicial para elegir el lane correcto.",
        "capability_tags": ["classification", "artifact_id"],
    },
    "unblob": {
        "group_key": "extraction",
        "purpose_summary": "Extrae firmwares y blobs empaquetados para reconstruir contenido utilizable por el scanner.",
        "capability_tags": ["firmware", "extraction", "container_extract"],
    },
    "binwalk": {
        "group_key": "extraction",
        "purpose_summary": "Complementa la extracción de blobs monolíticos y ayuda a descubrir contenido embebido adicional.",
        "capability_tags": ["classification", "extraction", "pivots"],
    },
    "payload-dumper-go": {
        "group_key": "extraction",
        "purpose_summary": "Extrae particiones desde payload.bin en OTAs Android A/B.",
        "capability_tags": ["firmware", "payload_extract", "partition_extract"],
    },
    "simg2img": {
        "group_key": "extraction",
        "purpose_summary": "Convierte imágenes sparse Android a RAW para facilitar su análisis y extracción.",
        "capability_tags": ["filesystem", "partition_extract"],
    },
    "fsck.erofs": {
        "group_key": "extraction",
        "purpose_summary": "Extrae particiones EROFS comunes en firmwares Android modernos.",
        "capability_tags": ["filesystem", "partition_extract"],
    },
    "debugfs": {
        "group_key": "extraction",
        "purpose_summary": "Lee y extrae contenido desde particiones ext2/ext4 sin montarlas.",
        "capability_tags": ["filesystem", "partition_extract"],
    },
    "unpack_bootimg.py": {
        "group_key": "extraction",
        "purpose_summary": "Desempaqueta boot, init_boot y vendor_boot para revisar kernel, ramdisk y propiedades.",
        "capability_tags": ["boot_images", "extraction"],
    },
    "lz4": {
        "group_key": "extraction",
        "purpose_summary": "Descomprime artefactos LZ4 usados en ramdisks y boot images.",
        "capability_tags": ["boot_images", "extraction"],
    },
    "cpio": {
        "group_key": "extraction",
        "purpose_summary": "Extrae archivos empaquetados en cpio durante el análisis de ramdisks y boot images.",
        "capability_tags": ["boot_images", "extraction"],
    },
    "unzip": {
        "group_key": "extraction",
        "purpose_summary": "Extrae APEX, APKs y otros contenedores ZIP detectados dentro del análisis.",
        "capability_tags": ["container_extract", "extraction"],
    },
    "apktool": {
        "group_key": "materialization",
        "purpose_summary": "Desempaqueta la APK y materializa manifest, recursos y smali para análisis estático.",
        "capability_tags": ["apk", "manifest", "resources", "smali", "materialization"],
    },
    "jadx": {
        "group_key": "materialization",
        "purpose_summary": "Decompila DEX a Java legible y extrae recursos útiles desde APKs.",
        "capability_tags": ["apk", "dex_to_java", "resources", "materialization"],
    },
    "aapt": {
        "group_key": "inspection",
        "purpose_summary": "Lee metadata de APKs embebidas, como package name y application label, sin decompilarlas.",
        "capability_tags": ["apk", "artifact_id", "inventory"],
    },
    "apkanalyzer": {
        "group_key": "inspection",
        "purpose_summary": "Actúa como fallback para extraer application-id y metadata básica de APKs.",
        "capability_tags": ["apk", "artifact_id", "inventory"],
    },
    "avbtool": {
        "group_key": "inspection",
        "purpose_summary": "Inspecciona vbmeta y descriptores AVB para revisar integridad, verity y firmas.",
        "capability_tags": ["firmware", "partition_metadata", "vbmeta"],
    },
    "strings": {
        "group_key": "inspection",
        "purpose_summary": "Extrae cadenas legibles desde blobs y binarios para alimentar hunting e inventarios.",
        "capability_tags": ["text_extraction", "binary_inspection", "ioc_hunting"],
    },
    "apkleaks": {
        "group_key": "secrets_iocs",
        "purpose_summary": "Busca secretos, endpoints, URLs y patrones sensibles en APKs con apoyo de desempaquetado.",
        "capability_tags": ["apk", "secrets", "urls", "static_hunting", "unpack_assisted"],
    },
    "trufflehog": {
        "group_key": "secrets_iocs",
        "purpose_summary": "Detecta secretos de alta señal mediante patrones y heurísticas especializadas.",
        "capability_tags": ["secrets", "static_hunting"],
    },
    "gitleaks": {
        "group_key": "secrets_iocs",
        "purpose_summary": "Escanea árboles de archivos buscando secretos con reglas especializadas.",
        "capability_tags": ["secrets", "static_hunting"],
    },
    "readelf": {
        "group_key": "binary_re",
        "purpose_summary": "Lee cabeceras, símbolos y secciones de binarios ELF para reversing estático.",
        "capability_tags": ["elf_metadata", "binary_inspection"],
    },
    "objdump": {
        "group_key": "binary_re",
        "purpose_summary": "Lista símbolos, desensamblado y metadatos útiles para triage de ELF.",
        "capability_tags": ["elf_metadata", "analysis"],
    },
    "rabin2": {
        "group_key": "binary_re",
        "purpose_summary": "Extrae información estructural y strings desde ELF y otros binarios.",
        "capability_tags": ["elf_metadata", "strings", "binary_inspection"],
    },
    "capa": {
        "group_key": "binary_re",
        "purpose_summary": "Identifica capacidades de seguridad y comportamiento en binarios compilados.",
        "capability_tags": ["binary_inspection", "analysis"],
    },
    "floss": {
        "group_key": "binary_re",
        "purpose_summary": "Recupera strings ofuscadas o embebidas desde binarios compilados.",
        "capability_tags": ["strings", "binary_inspection"],
    },
    "openssl": {
        "group_key": "validation",
        "purpose_summary": "Inspecciona certificados, PKCS#12 y material PKI extraído del firmware.",
        "capability_tags": ["pki", "certificates", "keystore"],
    },
    "syft": {
        "group_key": "sbom_vulns",
        "purpose_summary": "Genera un SBOM del filesystem extraído para inventariar paquetes y componentes detectables.",
        "capability_tags": ["sbom", "inventory"],
    },
    "grype": {
        "group_key": "sbom_vulns",
        "purpose_summary": "Cruza componentes detectados con un catálogo de CVEs para hallar vulnerabilidades conocidas.",
        "capability_tags": ["cves", "vulnerabilities"],
    },
    "mobsf": {
        "group_key": "sbom_vulns",
        "purpose_summary": "Aporta análisis estático móvil adicional para Android cuando la integración externa está disponible.",
        "capability_tags": ["apk", "mobile_static_analysis", "vulnerabilities"],
    },
}


def _fallback_purpose_summary(tool_name: str, lanes: list[str], description: str = "") -> str:
    if description.strip():
        return description.strip()
    lane_text = ", ".join(lanes) if lanes else "lanes no especificados"
    return f"Herramienta disponible en runtime para los lanes: {lane_text}."


def _tool_runtime_metadata(tool_name: str, lanes: list[str], *, description: str = "") -> dict[str, Any]:
    catalog = TOOL_PURPOSE_CATALOG.get(tool_name, {})
    group_key = str(catalog.get("group_key") or "uncategorized")
    group = TOOL_GROUPS.get(group_key, TOOL_GROUPS["uncategorized"])
    capability_tags = [str(item) for item in catalog.get("capability_tags", []) if str(item).strip()]
    capability_families = {CAPABILITY_TAG_FAMILIES.get(tag, tag) for tag in capability_tags}
    multifunctional = bool(catalog.get("multifunctional")) or len(capability_families) >= 2
    return {
        "group_key": group_key if group_key in TOOL_GROUPS else "uncategorized",
        "group_label": str(group.get("label") or TOOL_GROUPS["uncategorized"]["label"]),
        "group_order": int(group.get("order") or TOOL_GROUPS["uncategorized"]["order"]),
        "group_summary": str(group.get("summary") or TOOL_GROUPS["uncategorized"]["summary"]),
        "purpose_summary": str(catalog.get("purpose_summary") or _fallback_purpose_summary(tool_name, lanes, description)),
        "capability_tags": capability_tags,
        "multifunctional": multifunctional,
    }


def codex_connection_status(config: dict[str, Any] | None = None) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    command = str(runtime.get("codex", {}).get("command") or "codex")
    command_status = resolve_command(command, runtime)
    if not command_status["available"]:
        return {
            "connected": False,
            "command": command,
            "resolved_path": None,
            "resolution": command_status["resolution"],
            "status_text": "Codex CLI no esta disponible con la resolucion actual.",
        }
    try:
        completed = subprocess.run(
            [command, "login", "status"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=build_runtime_env(runtime),
        )
    except Exception as exc:
        return {
            "connected": False,
            "command": command,
            "resolved_path": command_status["resolved_path"],
            "resolution": command_status["resolution"],
            "status_text": f"No fue posible consultar la sesion de Codex: {exc}",
        }
    text = (completed.stdout or completed.stderr or "").strip()
    return {
        "connected": completed.returncode == 0 and "logged in" in text.lower(),
        "command": command,
        "resolved_path": command_status["resolved_path"],
        "resolution": command_status["resolution"],
        "status_text": text or "Sin salida de codex login status.",
    }


def configured_tool_statuses(config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    runtime = config or load_platform_config()["config"]
    lanes = runtime.get("tools", {}).get("lanes", {})
    external_tools = set((runtime.get("tools", {}).get("external", {}) or {}).keys())
    tool_paths = configured_tool_paths(runtime)
    status_mode = str(runtime.get("tools", {}).get("status_mode") or "").strip()
    declared_unavailable = {str(item) for item in runtime.get("tools", {}).get("declared_unavailable", []) or []}
    tool_map: dict[str, set[str]] = {}
    tool_phases: dict[str, set[str]] = {}
    for lane_name, tools in lanes.items():
        for tool_name in tools:
            if str(tool_name) in external_tools:
                continue
            tool_map.setdefault(str(tool_name), set()).add(str(lane_name))
            if lane_name == "firmware":
                hinted_phases = FIRMWARE_TOOL_PHASE_HINTS.get(str(tool_name), set())
                for phase in hinted_phases:
                    tool_phases.setdefault(str(tool_name), set()).add(str(phase))
    items: list[dict[str, Any]] = []
    for tool_name in sorted(tool_map):
        status = resolve_tool(tool_name, runtime)
        if (
            status_mode == "worker_declared"
            and not status["available"]
            and tool_name not in declared_unavailable
            and tool_paths.get(tool_name)
        ):
            status = {
                "name": tool_name,
                "available": True,
                "resolved_path": tool_paths[tool_name],
                "configured_path": tool_paths[tool_name],
                "resolution": "worker_declared",
            }
        metadata = _tool_runtime_metadata(tool_name, sorted(tool_map[tool_name]))
        items.append(
            {
                "name": tool_name,
                "lanes": sorted(tool_map[tool_name]),
                "phases": sorted(tool_phases.get(tool_name, set())),
                "available": status["available"],
                "resolved_path": status["resolved_path"],
                "configured_path": status["configured_path"],
                "resolution": status["resolution"],
                **metadata,
            }
        )
    return items


def configured_external_tool_statuses(config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    runtime = config or load_platform_config()["config"]
    external = runtime.get("tools", {}).get("external", {}) or {}
    items: list[dict[str, Any]] = []
    for tool_name in sorted(external):
        meta = external.get(tool_name, {}) or {}
        enabled = bool(meta.get("enabled"))
        metadata = _tool_runtime_metadata(
            tool_name,
            [str(item) for item in meta.get("lanes", [])],
            description=str(meta.get("description") or ""),
        )
        if tool_name == "mobsf":
            health = {"ok": False, "errors": [], "backend": {"mode": None}}
            if enabled:
                health = mobsf_healthcheck_data(allow_start=False)
            status_text = "Desactivada globalmente." if not enabled else (
                "; ".join(health.get("errors", [])) if health.get("errors") else "Disponible para jobs APK."
            )
            items.append(
                {
                    "name": tool_name,
                    "enabled": enabled,
                    "available": bool(health.get("ok")),
                    "lanes": list(meta.get("lanes", [])),
                    "description": str(meta.get("description") or ""),
                    "config_document": meta.get("config_document"),
                    "status_text": status_text,
                    "errors": list(health.get("errors", [])),
                    "mode": ((health.get("backend") or {}).get("mode") if isinstance(health, dict) else None),
                    **metadata,
                }
            )
            continue
        items.append(
            {
                "name": tool_name,
                "enabled": enabled,
                "available": False,
                "lanes": list(meta.get("lanes", [])),
                "description": str(meta.get("description") or ""),
                "config_document": meta.get("config_document"),
                "status_text": "Sin healthcheck específico todavía.",
                "errors": [],
                "mode": None,
                **metadata,
            }
        )
    return items


def runtime_overview(config: dict[str, Any] | None = None) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    return {
        "codex": codex_connection_status(runtime),
        "configs": [
            {"name": "scanner", "path": str(CONFIG_DIR / "scanner.local.yaml"), "exists": (CONFIG_DIR / "scanner.local.yaml").exists()},
            {"name": "mobsf", "path": str(CONFIG_DIR / "mobsf.local.yaml"), "exists": (CONFIG_DIR / "mobsf.local.yaml").exists()},
            {"name": "platform", "path": str(CONFIG_DIR / "platform.local.yaml"), "exists": (CONFIG_DIR / "platform.local.yaml").exists()},
        ],
        "skills": [
            {"name": path.name, "path": str(path / "SKILL.md")}
            for path in sorted(SKILLS_ROOT.iterdir())
            if path.is_dir() and (path / "SKILL.md").exists()
        ],
        "agents": [
            {"name": path.stem, "path": str(path)}
            for path in sorted(CODEX_AGENTS_ROOT.glob("*.toml"))
        ],
        "tool_groups": [
            {
                "key": key,
                "label": str(meta["label"]),
                "order": int(meta["order"]),
                "summary": str(meta["summary"]),
            }
            for key, meta in sorted(TOOL_GROUPS.items(), key=lambda item: int(item[1]["order"]))
        ],
        "tools": configured_tool_statuses(runtime),
        "external_tools": configured_external_tool_statuses(runtime),
        "firmware": {
            "families_enabled": list(runtime.get("firmware", {}).get("families_enabled", [])),
            "active_validation_policy": str(runtime.get("firmware", {}).get("active_validation_policy", "disabled")),
            "sub_lanes": [
                {
                    "name": name,
                    "description": str(item.get("description") or ""),
                    "phases": list(item.get("phases", [])),
                }
                for name, item in sorted((runtime.get("firmware", {}).get("sub_lanes", {}) or {}).items())
            ],
        },
    }
