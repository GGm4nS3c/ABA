from __future__ import annotations

import html
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, unquote, urlparse
from urllib.request import Request, urlopen

from scanner_mcp.config import normalize_artifact_type
from scanner_mcp.owasp_mobile import (
    classify_secret_owasp_mobile_2024,
    classify_vulnerability_owasp_mobile_2024,
    summarize_owasp_mobile_2024,
)

NOISE_DOMAINS = {
    "cordova.apache.org",
    "curl.se",
    "docs.sentry.io",
    "duckduckgo.com",
    "gcc.gnu.org",
    "schemas.android.com",
    "ssl.gstatic.com",
    "www.google.com",
    "www.w3.org",
}
COMMON_TLDS = {
    "ai",
    "app",
    "biz",
    "br",
    "ca",
    "ch",
    "cl",
    "co",
    "com",
    "de",
    "dev",
    "edu",
    "es",
    "fr",
    "gov",
    "info",
    "io",
    "it",
    "jp",
    "me",
    "mil",
    "mx",
    "net",
    "nl",
    "org",
    "ru",
    "tv",
    "uk",
    "us",
}
FINDINGS_LIMIT = 8
INTERESTING_FILES_LIMIT = 12
WEB_QUERY_LIMIT = 3
WEB_RESULTS_LIMIT = 4
WEB_TIMEOUT_SECONDS = 8
SECRET_BACKED_RULE_IDS = {"android.hardcoded_password_or_token", "android.hardcoded_crypto_key"}
ACTIONABLE_ENDPOINT_KEYWORDS = {
    "admin",
    "api",
    "broker",
    "download",
    "mqtt",
    "ota",
    "panel",
    "portal",
    "registry",
    "sota",
    "update",
    "updater",
}
NON_ACTIONABLE_CERT_HINTS = {"fsverity", "cacert", "system-ca", "systemca", "testkey", "verity"}
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 ]+PRIVATE KEY)-----[\s\S]+?-----END (?P=label)-----",
    re.MULTILINE,
)
EMBEDDED_CREDENTIAL_URL_PATTERN = re.compile(r"https?://[^\s:@]+:[^\s@]+@[^\s\"'<>`]+")
QUOTED_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd)\b[^\"'\n]{0,40}[\"'](?P<value>[^\"'\n]{4,})[\"']"
)
CRYPTO_KEY_ASSIGNMENT_PATTERN = re.compile(
    r"\b(?:KEY|SECRET|IV)[A-Z0-9_]*\b\s*=\s*[\"'](?P<value>[^\"'\n]{8,})[\"']"
)
MODEL_PATTERN = re.compile(r"\b(?:ZXHN[- ]?)?[A-Z]{1,6}\d{3,5}[A-Z]?\b")
TOKEN_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,}")
TITLE_LINK_PATTERN = re.compile(
    r"<a[^>]+class=\"result__a\"[^>]+href=\"(?P<href>[^\"]+)\"[^>]*>(?P<title>.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
SNIPPET_PATTERN = re.compile(
    r"<a[^>]+class=\"result__snippet\"[^>]*>(?P<snippet>.*?)</a>|<td class='result-snippet'>(?P<snippet_td>.*?)</td>",
    re.IGNORECASE | re.DOTALL,
)
LITE_LINK_PATTERN = re.compile(
    r"<a rel=\"nofollow\" href=\"(?P<href>[^\"]+)\" class='result-link'>(?P<title>.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
DOMAIN_HINT_PURPOSE = {
    "gpon": "CPE/ONT/router",
    "router": "CPE/ONT/router",
    "wifi": "CPE/ONT/router",
    "wlan": "CPE/ONT/router",
    "tr064": "CPE/ONT/router",
    "tr069": "CPE/ONT/router",
    "igd": "CPE/ONT/router",
    "mqtt": "embedded agent",
    "download": "embedded agent",
    "registry": "embedded agent",
    "grabaciones": "mobile application",
    "record": "mobile application",
}
CONTEXT_VENDOR_HINTS = {
    "entel": "Entel",
    "zte": "ZTE",
    "huawei": "Huawei",
    "movistar": "Movistar",
    "claro": "Claro",
    "sagemcom": "Sagemcom",
    "technicolor": "Technicolor",
    "arris": "Arris",
    "nokia": "Nokia",
    "fiberhome": "Fiberhome",
    "tp-link": "TP-Link",
    "tplink": "TP-Link",
}


def _classify_cert_inventory_item(item: dict[str, Any]) -> tuple[str, str]:
    classification = str(item.get("classification") or "").strip()
    sensitivity = str(item.get("sensitivity") or "").strip()
    if classification and sensitivity:
        return classification, sensitivity

    path = str(item.get("path") or "")
    lowered = path.lower()
    name = Path(path).name.lower()
    kind = str(item.get("kind") or "")
    suffix = Path(path).suffix.lower()

    if kind == "keystore" or suffix in {".p12", ".pfx", ".jks", ".bks", ".keystore"}:
        return "keystore", "auth_material"
    if any(token in lowered for token in ("privkey", "private", "client.key", "device.key")):
        return "private_key_material", "auth_material"
    if any(token in lowered for token in ("fsverity", "verity")):
        return "integrity_certificate", "public"
    if name == "ca.pem" or any(
        token in lowered
        for token in ("ca.root", "rootca", "root-ca", "root_ca", "certificateauthority", "cacert", "trust-anchor", "trust_anchor", "/cacerts/")
    ):
        return "public_ca", "public"
    if kind == "certificate":
        return "certificate", "unknown"
    return "unknown", "unknown"


def _cert_inventory_counts(inventory: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"total": 0, "auth_material": 0, "public": 0, "unknown": 0}
    for item in inventory:
        counts["total"] += 1
        _, sensitivity = _classify_cert_inventory_item(item)
        counts[sensitivity if sensitivity in counts else "unknown"] += 1
    return counts


def build_analysis(
    report: dict[str, Any],
    *,
    run_dir: Path,
) -> dict[str, Any]:
    artifact = report.get("artifact", {})
    findings = report.get("findings", {})
    scan = report.get("scan", {})
    artifact_type = normalize_artifact_type(str(artifact.get("type") or "artifact"))
    local_identity = _infer_local_identity(report)
    enrichment = _run_web_enrichment(local_identity, report)
    identity = _merge_identity(local_identity, enrichment)
    interesting_files = _collect_interesting_files(report, run_dir=run_dir)
    network_indicators = _build_network_indicators(findings)
    secret_items = _collect_secret_items(report)
    secrets_report = _build_secrets_report(secret_items)
    findings_report = _build_findings_report(report, secret_items)
    owasp_mobile_top_10 = (
        _build_owasp_mobile_top_10_summary(findings_report)
        if artifact_type == "apk"
        else {"version": "2024", "framework": "OWASP Mobile Top 10", "categories": []}
    )
    limitations = _build_limitations(scan, enrichment, report=report)
    highlights = _build_highlights(
        report,
        identity=identity,
        secrets_report=secrets_report,
        network_indicators=network_indicators,
        findings_report=findings_report,
        owasp_mobile_top_10=owasp_mobile_top_10,
    )

    analysis = {
        "language": "es",
        "overview": {
            "run_id": report.get("run_id"),
            "artifact_path": artifact.get("path"),
            "artifact_type": artifact_type,
            "project_name": artifact.get("project_name"),
            "analysis_context": artifact.get("analysis_context"),
            "scan_status": scan.get("status"),
            "tools_used": list(scan.get("tools_used", [])),
        },
        "identity": identity,
        "highlights": highlights,
        "interesting_files": interesting_files,
        "network_indicators": network_indicators,
        "secrets_report": secrets_report,
        "owasp_mobile_top_10_2024": owasp_mobile_top_10,
        "findings_report": findings_report,
        "limitations": limitations,
        "external_references": enrichment["references"],
        "family": report.get("family", {}),
        "methodology_steps": report.get("methodology_steps", []),
        "partition_inventory": report.get("partition_inventory", []),
        "filesystem_inventory": report.get("filesystem_inventory", []),
        "boot_artifacts": report.get("boot_artifacts", []),
        "apk_inventory": report.get("apk_inventory", []),
        "apex_inventory": report.get("apex_inventory", []),
        "windows_package_analysis": report.get("windows_package_analysis", {}),
        "embedded_artifact_catalog": report.get("embedded_artifact_catalog", []),
        "cert_keystore_inventory": report.get("cert_keystore_inventory", []),
        "sbom": report.get("sbom", {}),
        "active_validations": report.get("active_validations", []),
        "readable_material_registry": report.get("readable_material_registry", []),
        "materialization_coverage": report.get("materialization_coverage", {}),
        "observable_inventory": report.get("observable_inventory", {}),
        "observable_summary": report.get("observable_summary", {}),
        "observable_cleaned_paths": ((report.get("artifacts") or {}).get("observable_cleaned_paths") or {}),
        "observable_cleaning_summary": report.get("observable_cleaning_summary", {}),
        "prefilter_summary": report.get("prefilter_summary", {}),
        "ai_budget_metrics": report.get("ai_budget_metrics", {}),
        "intelligence_reviews": report.get("intelligence_reviews", {}),
        "intelligence_summary": report.get("intelligence_summary", {}),
        "secret_scan_layers_run": report.get("secret_scan_layers_run", []),
        "secret_scan_coverage": report.get("secret_scan_coverage", {}),
        "secret_scan_summary": report.get("secret_scan_summary", {}),
        "blocked_items": report.get("blocked_items", []),
        "high_value_secret_files": report.get("high_value_secret_files", []),
    }
    analysis["agent_summary_card"] = build_agent_summary_card(report, analysis, run_dir=run_dir)
    return analysis


def build_agent_summary_context_payload(
    report: dict[str, Any],
    analysis: dict[str, Any],
) -> dict[str, Any]:
    artifact = report.get("artifact", {}) or {}
    identity = analysis.get("identity", {}) or {}
    family = analysis.get("family", {}) or {}
    coverage = _build_agent_summary_coverage(report, analysis)
    evidence_summary = _build_agent_summary_evidence_summary(report, analysis)
    top_findings: list[dict[str, Any]] = []
    for item in (analysis.get("findings_report", []) or [])[:6]:
        top_findings.append(
            {
                "title": str(item.get("title") or item.get("rule_id") or "Hallazgo"),
                "kind": str(item.get("kind") or ""),
                "category": str(item.get("category") or ""),
                "severity": str(item.get("severity") or "medium"),
                "status": str(item.get("status") or ""),
                "summary": str(item.get("summary") or ""),
                "locations": list((item.get("locations") or [])[:2]),
            }
        )
    methodology = []
    for step in (analysis.get("methodology_steps", []) or [])[:10]:
        methodology.append(
            {
                "phase": str(step.get("phase") or ""),
                "title": str(step.get("title") or "Paso"),
                "status": str(step.get("status") or "unknown"),
                "reason": str(step.get("reason") or ""),
            }
        )
    network = analysis.get("network_indicators", {}) or {}
    return {
        "artifact_scope": _determine_artifact_scope(report, analysis),
        "artifact": {
            "name": str(
                artifact.get("artifact_name")
                or identity.get("label")
                or Path(str(artifact.get("path") or "artifact")).name
            ),
            "type": normalize_artifact_type(str(artifact.get("type") or "artifact")),
            "project_name": str(artifact.get("project_name") or ""),
            "analysis_context": str(artifact.get("analysis_context") or ""),
        },
        "identity": {
            "label": str(identity.get("label") or ""),
            "artifact_class": str(identity.get("artifact_class") or ""),
            "vendor": str(identity.get("vendor") or ""),
            "product_family": str(identity.get("product_family") or ""),
            "model": str(identity.get("model") or ""),
            "purpose": str(identity.get("purpose") or ""),
            "classification": str(identity.get("classification") or "unknown"),
            "confidence": str(identity.get("confidence") or "low"),
            "rationale": str(identity.get("rationale") or ""),
        },
        "family": {
            "family_detected": str(family.get("family_detected") or ""),
            "family_confidence": str(family.get("family_confidence") or ""),
            "pivot_reason": str(family.get("pivot_reason") or ""),
            "family_evidence": list((family.get("family_evidence") or [])[:8]),
        },
        "scan": {
            "status": str((report.get("scan") or {}).get("status") or "unknown"),
            "tools_used": list((report.get("scan") or {}).get("tools_used") or []),
            "errors": list((report.get("scan") or {}).get("errors") or []),
        },
        "coverage": coverage,
        "evidence_summary": evidence_summary,
        "methodology_steps": methodology,
        "top_findings": top_findings,
        "observable_summary": analysis.get("observable_summary", {}),
        "intelligence_summary": analysis.get("intelligence_summary", {}),
        "network_indicators": {
            "domains": [str(item.get("value") or "") for item in (network.get("domains") or [])[:5]],
            "endpoints": [str(item.get("value") or "") for item in _endpoint_items(network)[:5]],
            "urls": [str(item.get("value") or "") for item in (network.get("urls") or [])[:5]],
        },
        "limitations": list(analysis.get("limitations") or []),
    }


def build_agent_summary_card(
    report: dict[str, Any],
    analysis: dict[str, Any],
    *,
    run_dir: Path,
) -> dict[str, Any]:
    payload = build_agent_summary_context_payload(report, analysis)
    override = report.get("agent_summary_card", {}) or {}
    narrative = str(override.get("narrative") or "").strip()
    if not narrative:
        narrative = _build_agent_summary_narrative_fallback(
            report,
            analysis,
            run_dir=run_dir,
            payload=payload,
        )
    generated_at = str(override.get("generated_at") or _utc_now())
    source = str(override.get("source") or ("codex" if override.get("narrative") else "deterministic"))
    identity = analysis.get("identity", {}) or {}
    artifact = report.get("artifact", {}) or {}
    return {
        "title": str(
            override.get("title")
            or identity.get("label")
            or artifact.get("artifact_name")
            or Path(str(artifact.get("path") or "artifact")).name
        ),
        "status": str(override.get("status") or (report.get("scan", {}) or {}).get("status") or "unknown"),
        "generated_at": generated_at,
        "narrative": narrative,
        "coverage": payload["coverage"],
        "evidence_summary": payload["evidence_summary"],
        "limitations": payload["limitations"],
        "artifact_scope": payload["artifact_scope"],
        "source": source,
    }


def persist_analysis_outputs(run_dir: Path, report: dict[str, Any]) -> dict[str, str]:
    analysis = build_analysis(report, run_dir=run_dir)
    report["analysis"] = analysis
    analysis_json_path = run_dir / "analysis.json"
    analysis_md_path = run_dir / "analysis.md"
    analysis_json_path.write_text(json.dumps(analysis, indent=2, ensure_ascii=True), encoding="utf-8")
    analysis_md_path.write_text(render_analysis_markdown(report, analysis), encoding="utf-8")
    return {
        "analysis_json_path": str(analysis_json_path),
        "analysis_md_path": str(analysis_md_path),
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _determine_artifact_scope(report: dict[str, Any], analysis: dict[str, Any]) -> str:
    artifact_type = normalize_artifact_type(str((report.get("artifact") or {}).get("type") or "artifact"))
    family = str((analysis.get("family") or {}).get("family_detected") or "")
    apk_inventory = analysis.get("apk_inventory") or []
    if artifact_type == "firmware":
        if family == "packaged_agent":
            return "packaged_agent_analysis"
        if family == "android_ota_ab" and apk_inventory:
            return "firmware_with_embedded_app_inventory"
        return "firmware_static_analysis"
    if artifact_type == "apk":
        return "apk_deep_analysis"
    if artifact_type == "elf":
        return "elf_binary_analysis"
    if artifact_type in {"msix", "appx", "msixbundle", "appxbundle"}:
        return "windows_package_static_analysis"
    return "binary_static_analysis"


def _build_agent_summary_coverage(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    artifact_type = normalize_artifact_type(str((report.get("artifact") or {}).get("type") or "artifact"))
    family = str((analysis.get("family") or {}).get("family_detected") or "")
    secret_scan_coverage = analysis.get("secret_scan_coverage", {}) or {}
    materialization_coverage = analysis.get("materialization_coverage", {}) or {}
    intelligence_summary = analysis.get("intelligence_summary", {}) or {}
    blocked_items = analysis.get("blocked_items") or []
    analyzed: list[str] = ["Clasificación técnica e identidad inferida del artefacto."]
    not_analyzed: list[str] = []
    if materialization_coverage:
        analyzed.append(
            "Materialización legible del contenido persistido para dejar árboles reutilizables por herramientas y por la capa de inteligencia."
        )
        if int(materialization_coverage.get("materialized_files") or 0) > 0:
            analyzed.append(
                f"Cobertura de materialización: {int(materialization_coverage.get('materialized_files') or 0)} archivos materializados de {int(materialization_coverage.get('total_files') or 0)} inventariados."
            )
        if int(materialization_coverage.get("blocked_files") or 0) > 0:
            not_analyzed.append(
                f"{int(materialization_coverage.get('blocked_files') or 0)} archivos quedaron bloqueados durante la materialización legible."
            )
        if int(materialization_coverage.get("error_files") or 0) > 0:
            not_analyzed.append(
                f"{int(materialization_coverage.get('error_files') or 0)} archivos tuvieron error en la etapa de materialización."
            )
    if secret_scan_coverage:
        analyzed.append(
            "Búsqueda exhaustiva de secretos aplicada sobre el contenido persistido con capas de texto, binarios, parsers especializados y fallback."
        )
        if int(secret_scan_coverage.get("analyzed_files") or 0) > 0:
            analyzed.append(
                f"Cobertura de secretos: {int(secret_scan_coverage.get('analyzed_files') or 0)} archivos analizados de {int(secret_scan_coverage.get('total_files') or 0)} inventariados."
            )
        if int(secret_scan_coverage.get("blocked_files") or 0) > 0:
            not_analyzed.append(
                f"{int(secret_scan_coverage.get('blocked_files') or 0)} archivos quedaron bloqueados o con parseo restringido durante la búsqueda exhaustiva de secretos."
            )
        if int(secret_scan_coverage.get("error_files") or 0) > 0:
            not_analyzed.append(
                f"{int(secret_scan_coverage.get('error_files') or 0)} archivos tuvieron errores durante la cobertura exhaustiva de secretos."
            )
    if artifact_type == "firmware":
        analyzed.append("Lane principal de firmware ejecutado con extracción e inventario estructurado.")
        if analysis.get("partition_inventory"):
            analyzed.append("Inventario de particiones e imágenes asociadas al firmware.")
        if analysis.get("filesystem_inventory"):
            analyzed.append("Reconstrucción e inventario de file systems persistidos bajo rootfs.")
        if analysis.get("boot_artifacts"):
            analyzed.append("Análisis de boot artifacts y ramdisks disponibles.")
        if analysis.get("cert_keystore_inventory"):
            analyzed.append("Inventario de certificados, keystores y material PKI embebido.")
        if analysis.get("active_validations"):
            analyzed.append("Validaciones activas condicionales registradas por el scanner.")
        if analysis.get("apk_inventory"):
            analyzed.append("Inventario de APKs embebidas con clasificación reviewable/excluida.")
            not_analyzed.append("Se inventariaron APKs embebidas, pero no se ejecutó revisión profunda de APK en esta corrida.")
        if analysis.get("apex_inventory"):
            analyzed.append("Inventario de paquetes APEX extraídos del firmware.")
        if family == "android_ota_ab":
            analyzed.append("Metodología específica de Android OTA A/B aplicada sobre payload, particiones y boot images.")
    elif artifact_type == "apk":
        analyzed.extend(
            [
                "Revisión estática de recursos, manifiesto y código decompilado disponible.",
                "Consolidación de hallazgos y mapeo OWASP Mobile Top 10 cuando aplica.",
                "Búsqueda de secretos, endpoints y señales de red relevantes.",
            ]
        )
    elif artifact_type == "elf":
        analyzed.extend(
            [
                "Triage estático del binario ELF y su contexto operativo.",
                "Búsqueda de IOC de red, secretos y configuraciones embebidas.",
            ]
        )
    elif artifact_type in {"msix", "appx", "msixbundle", "appxbundle"}:
        package_analysis = analysis.get("windows_package_analysis", {}) or {}
        package_summary = package_analysis.get("summary", {}) or {}
        analyzed.extend(
            [
                "Manifiesto MSIX/AppX revisado para identidad, publisher, capabilities, dependencias, aplicaciones y extensiones.",
                (
                    f"Inventario PE: {int(package_summary.get('pe_metadata_analyzed_count') or 0)} binarios con metadata y "
                    f"{int(package_summary.get('pe_deep_analyzed_count') or 0)} con análisis capa/FLOSS."
                ),
                "Búsqueda de IOC de red, secretos y configuraciones sobre el contenido materializado.",
            ]
        )
        if package_summary.get("signature_present"):
            analyzed.append("Bloque AppxSignature.p7x localizado y metadata PKCS#7 extraída cuando fue compatible.")
            not_analyzed.append("No se realizó validación criptográfica completa de la cadena y del AppxBlockMap.")
    else:
        analyzed.extend(
            [
                "Triage estático del artefacto y consolidación de señales técnicas.",
                "Búsqueda de IOC de red, secretos y artefactos sensibles.",
            ]
        )

    if not analysis.get("findings_report"):
        not_analyzed.append("No se consolidaron hallazgos accionables adicionales más allá del inventario y la señal técnica recolectada.")

    if str((report.get("scan") or {}).get("status") or "") != "success":
        not_analyzed.append("La cobertura fue parcial; revisa limitaciones y errores de herramientas para entender lo que quedó inconcluso.")
    if blocked_items:
        not_analyzed.append("Hay archivos cifrados, corruptos o con material protegido que requieren revisión manual adicional.")
    if intelligence_summary:
        analyzed.append(
            "Clasificación semántica offline de observables por categoría para separar señal operativa, material público y ruido."
        )
        top_validated = list(intelligence_summary.get("top_validated") or [])
        if not top_validated:
            not_analyzed.append("La capa de inteligencia no priorizó observables adicionales con señal suficiente.")

    return {
        "analyzed": analyzed,
        "not_analyzed": not_analyzed,
        "status_note": (
            "Cobertura completa del lane principal, materialización legible, búsqueda exhaustiva de secretos e inteligencia especializada."
            if str((report.get("scan") or {}).get("status") or "") == "success"
            and int(secret_scan_coverage.get("uncovered_files") or 0) == 0
            and int(materialization_coverage.get("uncovered_files") or 0) == 0
            else "Cobertura parcial del lane principal, la materialización legible, la búsqueda exhaustiva de secretos o la inteligencia especializada; revisa bloqueos, errores y limitaciones."
        ),
    }


def _build_agent_summary_evidence_summary(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    summary = report.get("summary", {}) or {}
    cert_counts = _cert_inventory_counts(list(analysis.get("cert_keystore_inventory") or []))
    observable_summary = analysis.get("observable_summary", {}) or {}
    intelligence_summary = analysis.get("intelligence_summary", {}) or {}
    return {
        "findings_count": len(analysis.get("findings_report") or []),
        "highlights_count": len(analysis.get("highlights") or []),
        "secrets_count": int((analysis.get("secrets_report") or {}).get("count") or 0),
        "domains_count": int(summary.get("domains_count", 0) or 0),
        "endpoints_count": _endpoint_count(summary),
        "partitions_count": len(analysis.get("partition_inventory") or []),
        "filesystems_count": len(analysis.get("filesystem_inventory") or []),
        "boot_artifacts_count": len(analysis.get("boot_artifacts") or []),
        "apks_count": len(analysis.get("apk_inventory") or []),
        "apex_count": len(analysis.get("apex_inventory") or []),
        "cert_keystore_count": cert_counts["total"],
        "sensitive_cert_keystore_count": cert_counts["auth_material"],
        "public_trust_anchor_count": cert_counts["public"],
        "active_validations_count": len(analysis.get("active_validations") or []),
        "materialized_files_count": int((analysis.get("materialization_coverage") or {}).get("materialized_files") or 0),
        "materialization_blocked_files_count": int((analysis.get("materialization_coverage") or {}).get("blocked_files") or 0),
        "secret_scan_total_files": int((analysis.get("secret_scan_coverage") or {}).get("total_files") or 0),
        "secret_scan_analyzed_files": int((analysis.get("secret_scan_coverage") or {}).get("analyzed_files") or 0),
        "secret_scan_blocked_files": int((analysis.get("secret_scan_coverage") or {}).get("blocked_files") or 0),
        "high_value_secret_files_count": len(analysis.get("high_value_secret_files") or []),
        "observable_total_count": int(observable_summary.get("total_observables") or 0),
        "intelligence_validated_count": len(intelligence_summary.get("top_validated") or []),
        "intelligence_noise_count": len(intelligence_summary.get("top_noise") or []),
    }


def _build_agent_summary_narrative_fallback(
    report: dict[str, Any],
    analysis: dict[str, Any],
    *,
    run_dir: Path,
    payload: dict[str, Any],
) -> str:
    artifact_type = normalize_artifact_type(str((report.get("artifact") or {}).get("type") or "artifact"))
    if artifact_type == "firmware":
        return _build_firmware_summary_narrative(report, analysis, run_dir=run_dir, payload=payload)
    if artifact_type == "apk":
        return _build_apk_summary_narrative(report, analysis, payload=payload)
    if artifact_type == "elf":
        return _build_elf_summary_narrative(report, analysis, payload=payload)
    return _build_generic_summary_narrative(report, analysis, payload=payload)


def _build_firmware_summary_narrative(
    report: dict[str, Any],
    analysis: dict[str, Any],
    *,
    run_dir: Path,
    payload: dict[str, Any],
) -> str:
    artifact = report.get("artifact", {}) or {}
    identity = analysis.get("identity", {}) or {}
    family = analysis.get("family", {}) or {}
    ota_metadata = (report.get("raw_results") or {}).get("ota_metadata", {}) or {}
    evidence = payload.get("evidence_summary", {}) or {}
    sections: list[str] = []
    label = str(identity.get("label") or artifact.get("artifact_name") or Path(str(artifact.get("path") or "artifact")).name)
    purpose = str(identity.get("purpose") or "firmware")
    base = (
        f"Se analizó **{label}** como firmware y la evidencia consolidada lo clasifica como "
        f"**{identity.get('classification', 'unknown')}** con confianza **{identity.get('confidence', 'low')}**. "
        f"El resultado lo ubica como **{purpose}**"
    )
    if identity.get("vendor") or identity.get("model"):
        base += (
            f", asociado a **{identity.get('vendor') or 'vendor no identificado'}**"
            f" y al modelo/dispositivo **{identity.get('model') or 'no identificado'}**"
        )
    base += "."
    build_id = str(ota_metadata.get("post-build") or "").strip()
    sdk_level = str(ota_metadata.get("post-sdk-level") or "").strip()
    security_patch = str(ota_metadata.get("post-security-patch-level") or "").strip()
    android_version = _extract_android_version(build_id, str(artifact.get("analysis_context") or ""))
    if family.get("family_detected"):
        base += (
            f" El lane específico elegido fue **{family.get('family_detected')}**"
            f" con confianza **{family.get('family_confidence', 'low')}**."
        )
    if build_id:
        base += f" El build identificado es **{build_id}**."
    if android_version:
        base += f" La evidencia apunta a **Android {android_version}**."
    if sdk_level or security_patch:
        extra = []
        if sdk_level:
            extra.append(f"SDK {sdk_level}")
        if security_patch:
            extra.append(f"parche {security_patch}")
        base += f" El metadata OTA indica {' y '.join(extra)}."
    sections.append(base)

    extraction_bits: list[str] = []
    if evidence.get("partitions_count"):
        extraction_bits.append(f"{evidence['partitions_count']} particiones/imágenes inventariadas")
    if evidence.get("filesystems_count"):
        extraction_bits.append(f"{evidence['filesystems_count']} file systems reconstruidos")
    if evidence.get("boot_artifacts_count"):
        extraction_bits.append(f"{evidence['boot_artifacts_count']} boot artifacts analizados")
    if report.get("avb_artifacts"):
        extraction_bits.append(f"{len(report.get('avb_artifacts') or [])} artefactos AVB/vbmeta inspeccionados")
    if extraction_bits:
        sections.append(
            "En cobertura técnica se completó: " + ", ".join(extraction_bits) + "."
        )
    materialization = analysis.get("materialization_coverage", {}) or {}
    observable_summary = analysis.get("observable_summary", {}) or {}
    if materialization:
        sections.append(
            "La fase de desarme legible dejó "
            f"{int(materialization.get('materialized_files') or 0)} archivos materializados de "
            f"{int(materialization.get('total_files') or 0)} inventariados, "
            "dejando el contenido listo para hunting determinista y clasificación semántica offline."
        )
    if observable_summary:
        sections.append(
            "Sobre ese material se consolidaron "
            f"{int(observable_summary.get('total_observables') or 0)} observables: "
            f"{int(observable_summary.get('domains_count') or 0)} dominios, "
            f"{int(observable_summary.get('urls_count') or 0)} URLs, "
            f"{_endpoint_count(observable_summary)} endpoints, "
            f"{int(observable_summary.get('ips_count') or 0)} IPs, "
            f"{int(observable_summary.get('secrets_count') or 0)} secretos."
        )

    hardening = _collect_android_hardening_properties(run_dir)
    hardening_keys = [key for key in ("ro.secure", "ro.adb.secure", "ro.debuggable") if key in hardening]
    if hardening_keys:
        fragments = [f"{key}={hardening[key]['value']}" for key in hardening_keys]
        extra = []
        if "ro.force.debuggable" in hardening:
            extra.append(f"ro.force.debuggable={hardening['ro.force.debuggable']['value']}")
        if "security.perf_harden" in hardening:
            extra.append(f"security.perf_harden={hardening['security.perf_harden']['value']}")
        if extra:
            fragments.extend(extra[:2])
        sections.append(
            "Las propiedades de arranque disponibles apuntan a una build de producción/hardening activo, "
            f"con valores como {', '.join(fragments)}."
        )

    sensitive_bits: list[str] = []
    if evidence.get("sensitive_cert_keystore_count"):
        count = int(evidence["sensitive_cert_keystore_count"])
        sensitive_bits.append(
            f"{count} {'artefacto autenticador sensible inventariado' if count == 1 else 'artefactos autenticadores sensibles inventariados'}"
        )
    if evidence.get("public_trust_anchor_count"):
        count = int(evidence["public_trust_anchor_count"])
        sensitive_bits.append(
            f"{count} {'certificado público de confianza inventariado' if count == 1 else 'certificados públicos de confianza inventariados'}"
        )
    if evidence.get("secrets_count"):
        sensitive_bits.append(f"{evidence['secrets_count']} secretos consolidados")
    actionable = next(
        (
            item for item in (analysis.get("findings_report") or [])
            if str(item.get("category") or "") in {"endpoint_configuration", "mqtt_broker", "mtls_material", "sensitive_artifact"}
        ),
        None,
    )
    if sensitive_bits or actionable:
        paragraph = "En material PKI y configuración relevante se observó "
        details = []
        if sensitive_bits:
            details.append(", ".join(sensitive_bits))
        if actionable:
            details.append(str(actionable.get("summary") or "señal operativa o material embebido relevante"))
        paragraph += "; ".join(details) + "."
        sections.append(paragraph)

    validations = analysis.get("active_validations") or []
    if validations:
        statuses = Counter(str(item.get("status") or "unknown") for item in validations)
        status_text = ", ".join(f"{count} {status}" for status, count in sorted(statuses.items()))
        sections.append(
            f"Se registraron validaciones activas condicionales con el siguiente resultado: {status_text}."
        )
    intelligence_summary = analysis.get("intelligence_summary", {}) or {}
    if intelligence_summary.get("summary_text"):
        sections.append(str(intelligence_summary.get("summary_text")))

    coverage = payload.get("coverage", {}) or {}
    coverage_parts = []
    if coverage.get("analyzed"):
        coverage_parts.append("Se cubrieron " + "; ".join((coverage.get("analyzed") or [])[:4]).rstrip(".") + ".")
    if coverage.get("not_analyzed"):
        coverage_parts.append("Quedó fuera o inconcluso: " + "; ".join((coverage.get("not_analyzed") or [])[:3]).rstrip(".") + ".")
    limitations = list(analysis.get("limitations") or [])
    if limitations:
        coverage_parts.append("Limitaciones relevantes: " + "; ".join(limitations[:2]).rstrip(".") + ".")
    if coverage_parts:
        sections.append(" ".join(coverage_parts))

    return "\n\n".join(section.strip() for section in sections if section.strip())


def _build_apk_summary_narrative(
    report: dict[str, Any],
    analysis: dict[str, Any],
    *,
    payload: dict[str, Any],
) -> str:
    artifact = report.get("artifact", {}) or {}
    identity = analysis.get("identity", {}) or {}
    evidence = payload.get("evidence_summary", {}) or {}
    owasp = analysis.get("owasp_mobile_top_10_2024", {}) or {}
    package_name = str(artifact.get("package") or "package no identificado")
    label = str(identity.get("label") or artifact.get("artifact_name") or Path(str(artifact.get("path") or "artifact")).name)
    sections = [
        (
            f"Se analizó la APK **{label}** (`{package_name}`) y la evidencia la clasifica como "
            f"**{identity.get('classification', 'unknown')}** con confianza **{identity.get('confidence', 'low')}**. "
            f"Su propósito inferido es **{identity.get('purpose') or 'aplicación Android'}**."
        )
    ]
    if evidence.get("findings_count") or evidence.get("secrets_count"):
        sections.append(
            f"El análisis consolidó {evidence.get('findings_count', 0)} hallazgos y {evidence.get('secrets_count', 0)} secretos con señal suficiente, además de revisar recursos, manifiesto y código decompilado disponible."
        )
    if evidence.get("observable_total_count"):
        sections.append(
            f"La etapa de desarme legible y extracción bruta consolidó {evidence.get('observable_total_count', 0)} observables entre dominios, URLs, endpoints, IPs y secretos antes de la priorización semántica offline."
        )
    categories = owasp.get("categories") or []
    if categories:
        top = categories[0]
        sections.append(
            f"La clasificación OWASP Mobile Top 10 con más señal fue **{top.get('id')} {top.get('title')}**, con {top.get('count')} hallazgos asociados."
        )
    intelligence_summary = analysis.get("intelligence_summary", {}) or {}
    if intelligence_summary.get("summary_text"):
        sections.append(str(intelligence_summary.get("summary_text")))
    if analysis.get("limitations"):
        sections.append(
            "Limitaciones relevantes: " + "; ".join((analysis.get("limitations") or [])[:2]).rstrip(".") + "."
        )
    return "\n\n".join(section.strip() for section in sections if section.strip())


def _build_elf_summary_narrative(
    report: dict[str, Any],
    analysis: dict[str, Any],
    *,
    payload: dict[str, Any],
) -> str:
    artifact = report.get("artifact", {}) or {}
    identity = analysis.get("identity", {}) or {}
    evidence = payload.get("evidence_summary", {}) or {}
    label = str(identity.get("label") or artifact.get("artifact_name") or Path(str(artifact.get("path") or "artifact")).name)
    sections = [
        (
            f"Se analizó el binario ELF **{label}** y la evidencia lo ubica como "
            f"**{identity.get('classification', 'unknown')}** con confianza **{identity.get('confidence', 'low')}**. "
            f"El propósito inferido es **{identity.get('purpose') or 'binario embebido'}**."
        )
    ]
    if evidence.get("findings_count") or evidence.get("domains_count") or evidence.get("endpoints_count"):
        sections.append(
            f"El triage estático consolidó {evidence.get('findings_count', 0)} hallazgos, "
            f"{evidence.get('domains_count', 0)} dominios y {evidence.get('endpoints_count', 0)} endpoints con señal útil."
        )
    if evidence.get("secrets_count"):
        sections.append(f"También se detectaron {evidence.get('secrets_count')} secretos o configuraciones sensibles embebidas.")
    if analysis.get("intelligence_summary", {}).get("summary_text"):
        sections.append(str((analysis.get("intelligence_summary") or {}).get("summary_text")))
    if analysis.get("limitations"):
        sections.append(
            "Limitaciones relevantes: " + "; ".join((analysis.get("limitations") or [])[:2]).rstrip(".") + "."
        )
    return "\n\n".join(section.strip() for section in sections if section.strip())


def _build_generic_summary_narrative(
    report: dict[str, Any],
    analysis: dict[str, Any],
    *,
    payload: dict[str, Any],
) -> str:
    artifact = report.get("artifact", {}) or {}
    identity = analysis.get("identity", {}) or {}
    evidence = payload.get("evidence_summary", {}) or {}
    label = str(identity.get("label") or artifact.get("artifact_name") or Path(str(artifact.get("path") or "artifact")).name)
    sections = [
        (
            f"Se analizó **{label}** y la evidencia consolidada lo clasifica como "
            f"**{identity.get('classification', 'unknown')}** con confianza **{identity.get('confidence', 'low')}**. "
            f"El propósito inferido es **{identity.get('purpose') or 'artefacto técnico'}**."
        ),
        (
            f"El scanner consolidó {evidence.get('findings_count', 0)} hallazgos, "
            f"{evidence.get('secrets_count', 0)} secretos y {evidence.get('endpoints_count', 0)} endpoints con señal suficiente."
        ),
    ]
    if analysis.get("intelligence_summary", {}).get("summary_text"):
        sections.append(str((analysis.get("intelligence_summary") or {}).get("summary_text")))
    if analysis.get("limitations"):
        sections.append(
            "Limitaciones relevantes: " + "; ".join((analysis.get("limitations") or [])[:2]).rstrip(".") + "."
        )
    return "\n\n".join(section.strip() for section in sections if section.strip())


def _collect_android_hardening_properties(run_dir: Path) -> dict[str, dict[str, Any]]:
    keys = {"ro.secure", "ro.adb.secure", "ro.debuggable", "ro.force.debuggable", "security.perf_harden"}
    values: dict[str, dict[str, Any]] = {}
    candidates = [
        run_dir / "readable" / "rootfs/system/build.prop",
        run_dir / "readable" / "rootfs/vendor/build.prop",
        run_dir / "readable" / "rootfs/product/build.prop",
        run_dir / "readable" / "rootfs/default.prop",
    ]
    boot_root = run_dir / "script-results" / "tool-outputs" / "android-ota" / "boot"
    if boot_root.exists():
        candidates.extend(sorted(boot_root.glob("**/prop.default"))[:12])
        candidates.extend(sorted(boot_root.glob("**/default.prop"))[:12])
    for path in candidates:
        if not path.exists() or not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line_number, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key not in keys or key in values:
                continue
            values[key] = {"value": value.strip(), "path": str(path), "line": line_number}
    return values


def _extract_android_version(build_id: str, analysis_context: str) -> str | None:
    for candidate in (build_id, analysis_context):
        match = re.search(r"(?:^|[^\d])Android\s*(\d{1,2})(?:[^\d]|$)", candidate, re.IGNORECASE)
        if match:
            return match.group(1)
    match = re.search(r":(\d{1,2})/", build_id)
    if match:
        return match.group(1)
    return None


def render_analysis_markdown(report: dict[str, Any], analysis: dict[str, Any]) -> str:
    artifact = report.get("artifact", {})
    identity = analysis.get("identity", {})
    network = analysis.get("network_indicators", {})
    secrets = analysis.get("secrets_report", {})
    findings_report = analysis.get("findings_report", [])
    owasp_mobile = analysis.get("owasp_mobile_top_10_2024", {})
    family = analysis.get("family", {})
    agent_summary = analysis.get("agent_summary_card", {}) or {}
    materialization = analysis.get("materialization_coverage", {}) or {}
    observable_summary = analysis.get("observable_summary", {}) or {}
    prefilter_summary = analysis.get("prefilter_summary", {}) or {}
    ai_budget_metrics = analysis.get("ai_budget_metrics", {}) or {}
    intelligence_summary = analysis.get("intelligence_summary", {}) or {}
    intelligence_reviews = analysis.get("intelligence_reviews", {}) or {}
    windows_package = analysis.get("windows_package_analysis", {}) or {}
    lines = [
        "# Informe Analítico",
        "",
        "## Inteligencia Extraída",
        str(intelligence_summary.get("summary_text") or "Sin inteligencia consolidada adicional."),
        "",
        "### Cobertura de desarme y observables",
        (
            f"- Materialización: {int(materialization.get('materialized_files') or 0)} materializados / "
            f"{int(materialization.get('total_files') or 0)} inventariados; "
            f"bloqueados={int(materialization.get('blocked_files') or 0)}, errores={int(materialization.get('error_files') or 0)}"
        ),
        (
            f"- Observables: total={int(observable_summary.get('total_observables') or 0)}, "
            f"dominios={int(observable_summary.get('domains_count') or 0)}, "
            f"urls={int(observable_summary.get('urls_count') or 0)}, "
            f"endpoints={_endpoint_count(observable_summary)}, "
            f"ips={int(observable_summary.get('ips_count') or 0)}, "
            f"secretos={int(observable_summary.get('secrets_count') or 0)}"
        ),
        "",
    ]
    prefilter_buckets = prefilter_summary.get("buckets") or {}
    if isinstance(prefilter_buckets, dict) and prefilter_buckets:
        lines.append("### Prefiltro determinista")
        for bucket, metrics in prefilter_buckets.items():
            if not isinstance(metrics, dict):
                continue
            lines.append(
                f"- `{bucket}`: raw={int(metrics.get('raw_count') or 0)}, "
                f"omitidos={int(metrics.get('skipped_known_noise_count') or 0)}, "
                f"aceptados_sin_ia={int(metrics.get('accepted_deterministically_count') or 0)}, "
                f"enviados_a_ia={int(metrics.get('sent_to_ai_count') or 0)}"
            )
        lines.append("")
    ai_budget_buckets = ai_budget_metrics.get("buckets") or {}
    if isinstance(ai_budget_buckets, dict) and ai_budget_buckets:
        lines.append("### Presupuesto IA")
        for bucket, metrics in ai_budget_buckets.items():
            if not isinstance(metrics, dict):
                continue
            lines.append(
                f"- `{bucket}`: chunks={int(metrics.get('chunk_count') or 0)}, "
                f"payload_bytes={int(metrics.get('payload_bytes_total') or 0)}"
            )
        lines.append("")
    if intelligence_summary.get("top_validated"):
        lines.append("### Observables priorizados")
        for item in list(intelligence_summary.get("top_validated") or [])[:8]:
            lines.append(
                f"- [{item.get('bucket', 'unknown')}] `{item.get('kind', 'observable')}` "
                f"`{item.get('value', '')}` -> `{item.get('verdict', 'unknown')}`"
            )
            if item.get("reasoning_summary"):
                lines.append(f"  {item.get('reasoning_summary')}")
        lines.append("")
    if intelligence_summary.get("top_noise"):
        lines.append("### Ruido descartado")
        for item in list(intelligence_summary.get("top_noise") or [])[:8]:
            lines.append(
                f"- [{item.get('bucket', 'unknown')}] `{item.get('kind', 'observable')}` "
                f"`{item.get('value', '')}` -> `{item.get('verdict', 'unknown')}`"
            )
        lines.append("")
    if intelligence_reviews:
        lines.append("### Reviews por bucket")
        for category, review in intelligence_reviews.items():
            lines.append(
                f"- `{category}`: {review.get('reviewed_count', 0)} observables revisados. {review.get('summary', '')}"
            )
        lines.append("")
    lines.extend([
        "## Resumen Completo Del Analisis",
        str(agent_summary.get("narrative") or "Sin narrativa consolidada disponible."),
        "",
        "### Cobertura",
    ])
    coverage = agent_summary.get("coverage", {}) or {}
    for item in coverage.get("analyzed", [])[:8]:
        lines.append(f"- Analizado: {item}")
    for item in coverage.get("not_analyzed", [])[:8]:
        lines.append(f"- Fuera o inconcluso: {item}")
    if coverage.get("status_note"):
        lines.append(f"- Nota de cobertura: {coverage.get('status_note')}")
    lines.extend(
        [
            "",
        "## Resumen",
        (
            f"Se analizó `{artifact.get('path', 'desconocido')}` como artefacto de tipo "
            f"`{artifact.get('type', 'artifact')}`. "
            f"El análisis concluye que se trata de **{identity.get('label', 'artefacto no identificado')}** "
            f"con confianza **{identity.get('confidence', 'low')}** y clasificación **{identity.get('classification', 'unknown')}**."
        ),
            "",
            "## Qué Se Analizó",
            f"- Proyecto: `{artifact.get('project_name', 'desconocido')}`",
            f"- Ruta original: `{artifact.get('path', 'desconocida')}`",
            f"- Tipo normalizado: `{artifact.get('type', 'artifact')}`",
            f"- Contexto declarado: `{artifact.get('analysis_context') or 'sin contexto adicional'}`",
            f"- Herramientas: {', '.join(report.get('scan', {}).get('tools_used', [])) or 'sin herramientas registradas'}",
        ]
    )
    lines.extend(
        [
            "",
            "## Qué Parece Ser",
        f"- Etiqueta: `{identity.get('label', 'unknown')}`",
        f"- Clase: `{identity.get('artifact_class', 'unknown')}`",
        f"- Vendor: `{identity.get('vendor') or 'unknown'}`",
        f"- Familia: `{identity.get('product_family') or 'unknown'}`",
        f"- Modelo: `{identity.get('model') or 'unknown'}`",
        f"- Propósito: `{identity.get('purpose') or 'unknown'}`",
        f"- Racional: {identity.get('rationale', 'Sin explicación disponible.')}",
        ]
    )
    if family:
        lines.extend(
            [
                "",
                "## Familia de Firmware",
                f"- Familia detectada: `{family.get('family_detected', 'unknown')}`",
                f"- Confianza: `{family.get('family_confidence', 'low')}`",
            ]
        )
        for item in family.get("family_evidence", [])[:8]:
            lines.append(f"- Evidencia: `{item.get('type', 'signal')}` -> `{item.get('value', '')}`")
        if family.get("pivot_reason"):
            lines.append(f"- Pivot: {family.get('pivot_reason')}")
    if windows_package:
        package_summary = windows_package.get("summary", {}) or {}
        manifests = list(windows_package.get("manifests") or [])
        lines.extend(
            [
                "",
                "## Paquete Windows MSIX/AppX",
                f"- Estado: `{windows_package.get('status', 'unknown')}`",
                f"- Formato: `{windows_package.get('format', artifact.get('type', 'unknown'))}`",
                f"- Manifiestos: {int(package_summary.get('manifest_count') or 0)}",
                f"- Aplicaciones declaradas: {int(package_summary.get('applications_count') or 0)}",
                f"- Capabilities: {int(package_summary.get('capabilities_count') or 0)}",
                f"- Binarios PE: {int(package_summary.get('pe_count') or 0)}",
                f"- Binarios con análisis profundo: {int(package_summary.get('pe_deep_analyzed_count') or 0)}",
                f"- Firma presente: `{bool(package_summary.get('signature_present'))}`",
                f"- Full trust solicitado: `{bool(package_summary.get('full_trust_requested'))}`",
            ]
        )
        for manifest in manifests[:4]:
            package_identity = manifest.get("identity", {}) or {}
            lines.append(
                f"- Identidad: `{package_identity.get('Name', 'unknown')}` "
                f"versión `{package_identity.get('Version', 'unknown')}` publisher `{package_identity.get('Publisher', 'unknown')}`"
            )
            capability_names = [
                str(item.get("name") or "")
                for item in manifest.get("capabilities", [])
                if str(item.get("name") or "").strip()
            ]
            if capability_names:
                lines.append(f"- Capabilities declaradas: {', '.join(capability_names[:20])}")
        for item in list(windows_package.get("pe_inventory") or [])[:12]:
            lines.append(
                f"- PE `{item.get('member_name', 'unknown')}`: metadata=`{bool(item.get('metadata_analyzed'))}`, "
                f"profundo=`{bool(item.get('deep_analyzed'))}`"
            )
        for signature in list(windows_package.get("signatures") or [])[:4]:
            lines.append(
                f"- Firma `{signature.get('member_name', 'AppxSignature.p7x')}`: certificados="
                f"`{signature.get('certificate_parse_status', 'unknown')}`, verificación="
                f"`{signature.get('cryptographic_verification', 'not_performed')}`"
            )
    lines.extend(["", "## Clasificación OWASP Mobile Top 10"])
    categories = owasp_mobile.get("categories", [])
    if categories:
        for item in categories:
            lines.append(f"- `{item.get('id')}` {item.get('title')} ({item.get('count')} hallazgos)")
    else:
        lines.append("- Sin clasificación OWASP Mobile Top 10 aplicable o con señal suficiente.")

    lines.extend(["", "## Metodología Ejecutada"])
    if analysis.get("methodology_steps"):
        for step in analysis.get("methodology_steps", []):
            lines.append(
                f"- [{step.get('phase', 'phase')}] `{step.get('status', 'unknown')}` {step.get('title', 'Paso')}: {step.get('reason', '')}"
            )
    else:
        lines.append("- No se documentaron pasos metodológicos adicionales.")

    lines.extend(["", "## Evidencia Principal"])
    for item in analysis.get("highlights", []):
        lines.append(f"- [{item.get('category', 'general')}] {item.get('summary', '')}")
    if not analysis.get("highlights"):
        lines.append("- No se generaron highlights.")

    lines.extend(["", "## Hallazgos Detallados"])
    if findings_report:
        for item in findings_report:
            owasp_labels = ", ".join(
                f"{entry.get('id')} {entry.get('title')}" for entry in item.get("owasp_mobile_top_10_2024", [])
            )
            lines.append(
                f"- [{item.get('kind', 'finding')}] `{item.get('severity', 'medium')}` {item.get('title', 'Hallazgo')}"
            )
            if item.get("category"):
                lines.append(f"  Categoría: `{item.get('category')}`")
            if item.get("status"):
                lines.append(f"  Estado: `{item.get('status')}`")
            if owasp_labels:
                lines.append(f"  OWASP Mobile Top 10: {owasp_labels}")
            if item.get("summary"):
                lines.append(f"  Detalle: {item.get('summary')}")
            for location in item.get("locations", [])[:4]:
                lines.append(
                    f"  Ubicación: `{location.get('path', 'unknown')}:{location.get('line', 1)}` [{location.get('surface', 'text')}]"
                )
    else:
        lines.append("- No se consolidaron hallazgos detallados.")

    lines.extend(
        [
            "",
            "## Hallazgos De Red",
            f"- Dominios: {_values_preview(network.get('domains', []))}",
            f"- IPs: {_values_preview(network.get('ips', []))}",
            f"- URLs: {_values_preview(network.get('urls', []))}",
            f"- Endpoints: {_values_preview(_endpoint_items(network))}",
            "",
            "## Secretos Encontrados",
        ]
    )
    if analysis.get("partition_inventory") or analysis.get("filesystem_inventory"):
        lines.extend(["", "## Particiones y File Systems"])
        for item in analysis.get("partition_inventory", [])[:12]:
            lines.append(
                f"- Partición `{item.get('name', 'unknown')}`: `{item.get('file_info', 'unknown')}` -> RAW `{item.get('raw_file_info', 'unknown')}`"
            )
        for item in analysis.get("filesystem_inventory", [])[:12]:
            lines.append(
                f"- FS `{item.get('partition', 'unknown')}`: `{item.get('filesystem_type', 'unknown')}` estado `{item.get('status', 'unknown')}`"
            )
    if analysis.get("boot_artifacts"):
        lines.extend(["", "## Boot Artifacts"])
        for item in analysis.get("boot_artifacts", [])[:8]:
            lines.append(
                f"- `{Path(str(item.get('image', 'unknown'))).name}` -> estado `{item.get('status', 'unknown')}` en `{item.get('output_dir', 'unknown')}`"
            )
    if analysis.get("apk_inventory") or analysis.get("apex_inventory"):
        lines.extend(["", "## APKs y APEX"])
        for item in analysis.get("apk_inventory", [])[:12]:
            label = item.get("application_label") or item.get("name", "unknown")
            package_name = item.get("package_name") or "package_desconocido"
            state = "reviewable" if item.get("reviewable") else f"excluida ({item.get('classification', 'unknown')})"
            lines.append(
                f"- APK: `{label}` / `{package_name}` en `{item.get('path', 'unknown')}` [{state}]"
            )
        for item in analysis.get("apex_inventory", [])[:12]:
            lines.append(f"- APEX: `{item.get('name', 'unknown')}` en `{item.get('path', 'unknown')}`")
    if secrets.get("count"):
        for item in secrets.get("items", []):
            location = item.get("location", {})
            lines.extend(
                [
                    f"- Tipo: `{item.get('kind', 'secret')}`",
                    f"  Valor: `{item.get('value', '')}`",
                    f"  Fuente: `{item.get('source', 'unknown')}`",
                    f"  Confianza: `{item.get('confidence', 'medium')}`",
                    f"  Ubicación: `{location.get('path', 'unknown')}:{location.get('line', 1)}`",
                ]
            )
    else:
        lines.append("- No se identificaron secretos con señal suficiente.")

    lines.extend(["", "## Archivos Relevantes"])
    if analysis.get("interesting_files"):
        for item in analysis["interesting_files"]:
            lines.append(
                f"- `{item.get('path', 'unknown')}` [{item.get('category', 'file')}] {_prettify_reason(str(item.get('reason', '')))}"
            )
    else:
        lines.append("- No se destacaron archivos específicos.")

    lines.extend(["", "## Errores Y Limitaciones"])
    if analysis.get("limitations"):
        for item in analysis["limitations"]:
            lines.append(f"- {item}")
    else:
        lines.append("- Sin limitaciones relevantes registradas.")
    if analysis.get("cert_keystore_inventory"):
        lines.extend(["", "## Certificados y Keystores"])
        for item in analysis.get("cert_keystore_inventory", [])[:16]:
            classification, sensitivity = _classify_cert_inventory_item(item)
            details = [str(item.get("kind", "artifact"))]
            if classification and classification != str(item.get("kind", "")):
                details.append(classification)
            if sensitivity and sensitivity != "unknown":
                details.append(sensitivity)
            lines.append(f"- `{' / '.join(details)}` `{item.get('path', 'unknown')}`")
    if analysis.get("active_validations"):
        lines.extend(["", "## Validaciones Activas"])
        for item in analysis.get("active_validations", [])[:16]:
            lines.append(
                f"- `{item.get('protocol', 'validation')}` sobre `{item.get('target', 'unknown')}` -> `{item.get('status', 'unknown')}` ({item.get('reason', '')})"
            )

    lines.extend(["", "## Referencias Externas"])
    if analysis.get("external_references"):
        for ref in analysis["external_references"]:
            lines.append(f"- [{ref.get('title', ref.get('url', 'referencia'))}]({ref.get('url', '')})")
    else:
        lines.append("- No se obtuvieron referencias externas.")
    return "\n".join(lines) + "\n"


def _values_preview(items: list[dict[str, Any]]) -> str:
    values = [str(item.get("value", "")) for item in items[:FINDINGS_LIMIT] if str(item.get("value", "")).strip()]
    return ", ".join(values) if values else "sin hallazgos"


def _prettify_reason(reason: str) -> str:
    if not reason:
        return "Archivo relevante por señal técnica observada durante el análisis."
    normalized = reason.replace("_", " ")
    normalized = normalized.replace("api endpoints", "API endpoints")
    normalized = normalized.replace("candidate secrets", "candidate secrets")
    normalized = normalized.replace("artifact:", "artefacto técnico: ")
    normalized = normalized.replace("vulnerability:", "vulnerabilidad: ")
    normalized = normalized.replace("api endpoints:", "API endpoints: ")
    normalized = normalized.replace("candidate secrets:", "secretos candidatos: ")
    normalized = normalized.replace("domains:", "dominios: ")
    normalized = normalized.replace("urls:", "URLs: ")
    return " · ".join(chunk.strip() for chunk in normalized.split(";") if chunk.strip())


def _base_domain(host: str) -> str:
    labels = [label for label in host.lower().split(".") if label]
    if len(labels) < 2:
        return host.lower()
    return ".".join(labels[-2:])


def _display_label(value: str | None) -> str:
    raw = str(value or "").strip().replace("-", " ").replace("_", " ")
    if not raw:
        return ""
    tokens = [token for token in re.split(r"\s+", raw) if token]
    return " ".join(token.capitalize() if token.islower() else token for token in tokens)


def _tokenize(text: str) -> list[str]:
    return [token.lower() for token in TOKEN_PATTERN.findall(text) if len(token) >= 3]


def _extract_host(value: str) -> str | None:
    parsed = urlparse(value)
    host = parsed.hostname or ""
    return host.lower() if host else None


def _endpoint_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return list(payload.get("endpoints") or payload.get("api_endpoints") or [])


def _endpoint_count(payload: dict[str, Any]) -> int:
    return int(payload.get("endpoints_count", payload.get("api_endpoints_count", 0)) or 0)


def _infer_first_party_root(findings: dict[str, Any]) -> str | None:
    counter: Counter[str] = Counter()
    for item in findings.get("domains", []):
        value = str(item.get("value", "")).strip().lower()
        if value and value not in NOISE_DOMAINS:
            counter[_base_domain(value)] += 2
    for bucket in ("endpoints", "api_endpoints", "urls"):
        for item in findings.get(bucket, []):
            host = _extract_host(str(item.get("value", "")) or "")
            if host and host not in NOISE_DOMAINS:
                counter[_base_domain(host)] += 1
    if not counter:
        return None
    return counter.most_common(1)[0][0]


def _infer_local_identity(report: dict[str, Any]) -> dict[str, Any]:
    artifact = report.get("artifact", {})
    findings = report.get("findings", {})
    artifact_type = normalize_artifact_type(str(artifact.get("type") or "artifact"))
    analysis_context = str(artifact.get("analysis_context") or "").strip()
    app_name = str(artifact.get("app_name") or "").strip()
    package = str(artifact.get("package") or "").strip()
    first_party_root = _infer_first_party_root(findings)
    evidence: list[dict[str, Any]] = []
    label = app_name or artifact.get("artifact_name") or Path(str(artifact.get("path") or "artifact")).stem
    vendor = None
    product_family = None
    model = None
    purpose = None
    confidence = "low"
    classification = "unknown"
    context_hints = _extract_context_identity_hints(analysis_context)
    context_type = _artifact_type_from_user_context(analysis_context)

    if analysis_context:
        evidence.append({"type": "user_context", "value": analysis_context})

    if artifact_type == "apk":
        artifact_class = "android_application"
        if app_name:
            evidence.append({"type": "app_name", "value": app_name})
        if package:
            evidence.append({"type": "package", "value": package})
        if first_party_root:
            evidence.append({"type": "first_party_domain", "value": first_party_root})
        joined = " ".join(filter(None, [app_name, package, first_party_root or ""])).lower()
        if "aloha" in joined:
            vendor = "Aloha"
            product_family = app_name or "Aloha"
            label = app_name or "Aloha"
            confidence = "high" if first_party_root else "medium"
            classification = "identified" if first_party_root else "likely"
        purpose = "aplicación móvil Android"
        rationale = (
            "La identificación local se apoya en el package/app_name y en los dominios/endpoints first-party "
            "extraídos del contenido de la APK."
        )
    elif artifact_type == "firmware":
        artifact_class = "firmware_image"
        firmware_family = report.get("family", {}) or {}
        ota_metadata = report.get("raw_results", {}).get("ota_metadata", {}) or {}
        source_text = " ".join(
            [
                str(artifact.get("app_name") or ""),
                str(artifact.get("path") or ""),
                " ".join(str(item.get("value", "")) for item in findings.get("domains", [])[:6]),
                " ".join(str(item.get("value", "")) for item in _endpoint_items(findings)[:6]),
                " ".join(str(item.get("value", "")) for item in findings.get("candidate_secrets", [])[:6]),
            ]
        )
        normalized_source_text = re.sub(r"[^A-Za-z0-9]+", " ", source_text)
        model_match = MODEL_PATTERN.search(normalized_source_text)
        if model_match:
            model = model_match.group(0).replace("ZXHN ", "").replace("ZXHN-", "")
            evidence.append({"type": "model_hint", "value": model_match.group(0)})
            label = model_match.group(0)
            classification = "likely"
            confidence = "medium"
        if firmware_family.get("family_detected"):
            evidence.append({"type": "firmware_family", "value": str(firmware_family.get("family_detected"))})
            if firmware_family.get("family_detected") == "android_ota_ab":
                artifact_class = "android_ota_firmware"
                classification = "identified" if firmware_family.get("family_confidence") == "high" else "likely"
                confidence = str(firmware_family.get("family_confidence") or confidence)
                purpose = "OTA Android A/B"
            elif firmware_family.get("family_detected") == "packaged_agent":
                artifact_class = "firmware_package"
                classification = "likely"
                confidence = str(firmware_family.get("family_confidence") or confidence)
                purpose = "paquete de agentes/binarios embebidos"
            elif firmware_family.get("family_detected") == "router_ont_linux":
                classification = "likely"
                confidence = str(firmware_family.get("family_confidence") or confidence)
        if ota_metadata:
            pre_device = str(ota_metadata.get("pre-device") or "").strip()
            post_build = str(ota_metadata.get("post-build") or "").strip()
            if pre_device:
                evidence.append({"type": "ota_pre_device", "value": pre_device})
                model = model or pre_device
                label = pre_device
            if post_build:
                evidence.append({"type": "ota_post_build", "value": post_build})
            if "entel" in f"{pre_device} {post_build}".lower():
                vendor = vendor or "Entel"
            if pre_device and not purpose:
                purpose = "OTA Android A/B"
        inferred_purpose = _infer_firmware_purpose(report)
        if inferred_purpose:
            purpose = inferred_purpose
            evidence.append({"type": "purpose_hint", "value": purpose})
        rationale = (
            "La identificación local se apoya en el nombre de la imagen, modelos detectados y servicios/protocolos "
            "encontrados en la extracción del firmware."
        )
    elif artifact_type == "elf":
        artifact_class = "elf_binary"
        evidence.append({"type": "sample_name", "value": label})
        purpose = _infer_elf_purpose(report)
        if purpose:
            evidence.append({"type": "purpose_hint", "value": purpose})
            confidence = "medium"
            classification = "likely"
        rationale = (
            "La identificación local se apoya en strings, protocolos, rutas y endpoints extraídos del binario ELF."
        )
    elif artifact_type in {"msix", "appx", "msixbundle", "appxbundle"}:
        artifact_class = "windows_application_package"
        package_analysis = report.get("windows_package_analysis", {}) or {}
        manifests = list(package_analysis.get("manifests") or [])
        primary_manifest = manifests[0] if manifests else {}
        identity_data = primary_manifest.get("identity", {}) or {}
        properties = primary_manifest.get("properties", {}) or {}
        package_name = str(identity_data.get("Name") or package or "").strip()
        publisher = str(properties.get("PublisherDisplayName") or identity_data.get("Publisher") or "").strip()
        if package_name:
            evidence.append({"type": "package_identity", "value": package_name})
            label = str(properties.get("DisplayName") or app_name or package_name)
            classification = "identified"
            confidence = "high"
        if publisher:
            evidence.append({"type": "publisher", "value": publisher})
            vendor = publisher
        version = str(identity_data.get("Version") or "").strip()
        if version:
            evidence.append({"type": "package_version", "value": version})
        capability_names = [
            str(item.get("name") or "")
            for manifest in manifests
            for item in manifest.get("capabilities", [])
            if str(item.get("name") or "").strip()
        ]
        if capability_names:
            evidence.append({"type": "capabilities", "value": ", ".join(capability_names[:12])})
        purpose = "paquete de aplicación Windows MSIX/AppX"
        rationale = (
            "La identificación local se apoya en AppxManifest/AppxBundleManifest, identidad del paquete, "
            "publisher, capabilities y ejecutables PE declarados."
        )
    else:
        artifact_class = artifact_type
        rationale = "No existen reglas específicas de identidad para este tipo de artefacto."

    if context_hints.get("vendor") and not vendor:
        vendor = str(context_hints["vendor"])
        evidence.append({"type": "user_context_vendor", "value": vendor})
    if context_hints.get("model") and not model:
        model = str(context_hints["model"])
        evidence.append({"type": "user_context_model", "value": model})
        if artifact_type == "firmware" and not product_family:
            product_family = model
    if context_hints.get("purpose"):
        context_purpose = str(context_hints["purpose"])
        if not purpose or purpose in {"OTA Android A/B", "aplicación móvil Android"}:
            purpose = context_purpose
            evidence.append({"type": "user_context_purpose", "value": purpose})
    if analysis_context and classification == "unknown" and any(
        [context_hints.get("vendor"), context_hints.get("model"), context_hints.get("purpose")]
    ):
        classification = "likely"
        confidence = "medium"
    if analysis_context:
        rationale += " Se incorporó el contexto declarado por el usuario como pista blanda para vendor/modelo/propósito."
        if context_type and context_type != artifact_type:
            rationale += (
                f" El contexto sugiere {context_type}, pero el contenido del artefacto se clasificó como {artifact_type}; "
                "se privilegió la evidencia técnica."
            )

    return {
        "artifact_class": artifact_class,
        "vendor": vendor,
        "product_family": product_family,
        "model": model,
        "purpose": purpose,
        "label": _display_label(str(label)),
        "confidence": confidence,
        "classification": classification,
        "rationale": rationale,
        "supporting_evidence": evidence,
        "external_references": [],
    }


def _infer_firmware_purpose(report: dict[str, Any]) -> str | None:
    hints = _collect_text_hints(report)
    for token, purpose in DOMAIN_HINT_PURPOSE.items():
        if token in hints and purpose == "CPE/ONT/router":
            return "firmware de CPE/ONT/router"
    if any(token in hints for token in ("mqtt", "download", "registry")):
        return "firmware con agentes o servicios embebidos"
    return None


def _infer_elf_purpose(report: dict[str, Any]) -> str | None:
    hints = _collect_text_hints(report)
    if any(token in hints for token in ("mqtt", "registry", "download", "install")):
        return "agente o servicio embebido con comunicación remota"
    if any(token in hints for token in ("ssl", "tls", "auth")):
        return "componente de red o autenticación"
    return None


def _collect_text_hints(report: dict[str, Any]) -> str:
    artifact = report.get("artifact", {})
    findings = report.get("findings", {})
    return " ".join(
        [
            str(artifact.get("app_name") or ""),
            str(artifact.get("path") or ""),
            str(artifact.get("analysis_context") or ""),
            " ".join(str(item.get("value", "")) for item in findings.get("domains", [])[:10]),
            " ".join(str(item.get("value", "")) for item in findings.get("urls", [])[:10]),
            " ".join(str(item.get("value", "")) for item in _endpoint_items(findings)[:10]),
            " ".join(str(item.get("note", "")) for item in findings.get("candidate_secrets", [])[:10]),
        ]
    ).lower()


def _artifact_type_from_user_context(text: str | None) -> str | None:
    normalized = " ".join(str(text or "").strip().lower().split())
    if not normalized:
        return None
    if any(token in normalized for token in ("apk", "android app", "aplicacion movil", "launcher", "mobile app")):
        return "apk"
    if any(
        token in normalized
        for token in ("firmware", "ota", "router", "ont", "onu", "cpe", "modem", "stb", "set top box", "android tv", "deco")
    ):
        return "firmware"
    if any(token in normalized for token in ("elf", ".so", "daemon", "agente embebido", "shared object")):
        return "elf"
    if any(token in normalized for token in ("exe", "dll", "windows", "pe", "msi")):
        return "binary"
    return None


def _extract_context_identity_hints(text: str | None) -> dict[str, str | None]:
    normalized = " ".join(str(text or "").strip().lower().split())
    if not normalized:
        return {"vendor": None, "model": None, "purpose": None}

    vendor = next((label for token, label in CONTEXT_VENDOR_HINTS.items() if token in normalized), None)
    model_match = MODEL_PATTERN.search(re.sub(r"[^A-Za-z0-9]+", " ", normalized.upper()))
    model = model_match.group(0) if model_match else None

    purpose = None
    if any(token in normalized for token in ("stb", "set top box", "android tv", "deco", "iptv")):
        purpose = "firmware de STB/Android TV"
    elif any(token in normalized for token in ("router", "ont", "onu", "cpe", "modem", "gpon")):
        purpose = "firmware de CPE/ONT/router"
    elif any(token in normalized for token in ("agent", "agente", "daemon")):
        purpose = "paquete de agentes/binarios embebidos"
    elif "apk" in normalized or "android app" in normalized:
        purpose = "aplicación móvil Android"

    return {"vendor": vendor, "model": model, "purpose": purpose}


def _build_queries(local_identity: dict[str, Any], report: dict[str, Any]) -> list[str]:
    artifact = report.get("artifact", {})
    findings = report.get("findings", {})
    queries: list[str] = []
    first_party_root = _infer_first_party_root(findings)
    model = str(local_identity.get("model") or "").strip()
    label = str(local_identity.get("label") or "").strip()
    package = str(artifact.get("package") or "").strip()
    artifact_type = normalize_artifact_type(str(artifact.get("type") or "artifact"))

    if artifact_type == "apk":
        if first_party_root:
            queries.append(first_party_root)
        if label and first_party_root:
            queries.append(f"{label} {first_party_root}")
        if package:
            queries.append(package)
    elif artifact_type == "firmware":
        if model:
            queries.append(f"{model} firmware")
            queries.append(f"{model} router")
        if label and label not in queries:
            queries.append(label)
    elif artifact_type == "elf":
        if first_party_root:
            queries.append(first_party_root)
        if label:
            queries.append(f"{label} binary")

    deduped: list[str] = []
    seen: set[str] = set()
    for query in queries:
        normalized = " ".join(query.split())
        if not normalized or normalized.lower() in seen:
            continue
        seen.add(normalized.lower())
        deduped.append(normalized)
        if len(deduped) >= WEB_QUERY_LIMIT:
            break
    return deduped


def _run_web_enrichment(local_identity: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    references: list[dict[str, Any]] = []
    limitations: list[str] = []
    query_terms = _build_queries(local_identity, report)
    for query in query_terms:
        try:
            for result in _search_duckduckgo(query):
                if result["url"] in {item["url"] for item in references}:
                    continue
                result["query"] = query
                references.append(result)
                if len(references) >= WEB_RESULTS_LIMIT:
                    break
        except Exception as exc:
            limitations.append(f"web_enrichment_failed[{query}]: {exc}")
        if len(references) >= WEB_RESULTS_LIMIT:
            break
    return {"queries": query_terms, "references": references, "limitations": limitations}


def _search_duckduckgo(query: str) -> list[dict[str, Any]]:
    url = f"https://html.duckduckgo.com/html/?q={quote_plus(query)}"
    request = Request(url, headers={"User-Agent": "Mozilla/5.0 scanner-mcp/0.1"})
    with urlopen(request, timeout=WEB_TIMEOUT_SECONDS) as response:
        html_text = response.read().decode("utf-8", errors="ignore")
    results: list[dict[str, Any]] = []
    snippets = [html.unescape(_strip_tags(match.group("snippet") or match.group("snippet_td") or "")) for match in SNIPPET_PATTERN.finditer(html_text)]
    title_matches = list(TITLE_LINK_PATTERN.finditer(html_text)) or list(LITE_LINK_PATTERN.finditer(html_text))
    for index, match in enumerate(title_matches):
        url_value = _resolve_duckduckgo_redirect(match.group("href"))
        if not url_value:
            continue
        title = html.unescape(_strip_tags(match.group("title"))).strip()
        snippet = snippets[index].strip() if index < len(snippets) else ""
        host = urlparse(url_value).hostname or ""
        source_type = "secondary"
        if host:
            if any(token in host for token in ("github.com", "play.google.com", "apps.apple.com")):
                source_type = "official"
            elif host and not host.endswith("duckduckgo.com"):
                source_type = "official"
        results.append(
            {
                "title": title or url_value,
                "url": url_value,
                "snippet": snippet,
                "source_type": source_type,
            }
        )
        if len(results) >= WEB_RESULTS_LIMIT:
            break
    return results


def _resolve_duckduckgo_redirect(value: str) -> str:
    if value.startswith("//"):
        value = f"https:{value}"
    parsed = urlparse(value)
    if parsed.netloc.endswith("duckduckgo.com"):
        target = parse_qs(parsed.query).get("uddg", [])
        if target:
            return unquote(target[0])
    return value


def _strip_tags(value: str) -> str:
    return re.sub(r"<[^>]+>", " ", value or "").replace("\n", " ").strip()


def _merge_identity(local_identity: dict[str, Any], enrichment: dict[str, Any]) -> dict[str, Any]:
    identity = dict(local_identity)
    references = list(enrichment.get("references", []))
    identity["external_references"] = references
    titles_blob = " ".join(
        f"{ref.get('title', '')} {ref.get('snippet', '')} {ref.get('url', '')}" for ref in references
    ).lower()

    if identity.get("artifact_class") == "firmware_image":
        model = str(identity.get("model") or "").strip()
        if not model:
            inferred_model = MODEL_PATTERN.search(re.sub(r"[^A-Za-z0-9]+", " ", titles_blob.upper()))
            if inferred_model:
                model = inferred_model.group(0).replace("ZXHN ", "").replace("ZXHN-", "")
                identity["model"] = model
        if model and model.lower() in titles_blob:
            match = re.search(rf"([a-z0-9 ._-]+)\b{re.escape(model.lower())}\b", titles_blob)
            if match:
                prefix = match.group(1).strip(" -_.")
                if prefix and len(prefix.split()) <= 3:
                    vendor_candidate = prefix.split()[-1]
                    if vendor_candidate and vendor_candidate not in {"router", "firmware"}:
                        identity["vendor"] = _display_label(vendor_candidate)
            if "zte" in titles_blob:
                identity["vendor"] = "ZTE"
            if "zxhn" in titles_blob and model:
                identity["product_family"] = f"ZXHN {model}"
            if any(token in titles_blob for token in ("gpon", "ont", "gateway", "router")):
                identity["purpose"] = "firmware de CPE/ONT/router"
            identity["classification"] = "identified"
            identity["confidence"] = "high"
            if identity.get("product_family") or identity.get("vendor"):
                identity["label"] = " ".join(
                    part
                    for part in [
                        identity.get("vendor"),
                        identity.get("product_family") or identity.get("model"),
                        "firmware",
                    ]
                    if part
                )
        elif references and any(token in titles_blob for token in ("f6600p", "zte", "gpon", "router", "ont")):
            if "zte" in titles_blob:
                identity["vendor"] = identity.get("vendor") or "ZTE"
            if model:
                identity["model"] = model
            if any(token in titles_blob for token in ("gpon", "ont", "gateway", "router")):
                identity["purpose"] = "firmware de CPE/ONT/router"
            identity["classification"] = "likely"
            identity["confidence"] = "medium"

    if identity.get("artifact_class") == "android_application":
        first_party_ref = next(
            (ref for ref in references if "turnosaloha.com" in ref.get("url", "")),
            None,
        )
        if first_party_ref:
            identity["classification"] = "identified"
            identity["confidence"] = "high"
            if not identity.get("vendor"):
                identity["vendor"] = "Aloha"
            if not identity.get("product_family"):
                identity["product_family"] = identity.get("label") or "Aloha"

    if identity.get("artifact_class") == "elf_binary" and references:
        if identity.get("classification") == "unknown":
            identity["classification"] = "likely"
            identity["confidence"] = "medium"

    rationale = str(identity.get("rationale") or "").strip()
    if references:
        rationale += " La evidencia externa se usó para corroborar identidad, vendor o propósito."
    identity["rationale"] = rationale.strip()
    return identity


def _build_network_indicators(findings: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    return {
        "domains": findings.get("domains", [])[:FINDINGS_LIMIT],
        "ips": findings.get("ips", [])[:FINDINGS_LIMIT],
        "urls": findings.get("urls", [])[:FINDINGS_LIMIT],
        "endpoints": _endpoint_items(findings)[:FINDINGS_LIMIT],
        "repo_urls": findings.get("repo_urls", [])[:FINDINGS_LIMIT],
    }


def _materialize_secret_value(item: dict[str, Any]) -> str:
    kind = str(item.get("kind") or "")
    value = str(item.get("value") or "")
    if kind != "pem_private_key":
        return value
    location = item.get("location", {})
    path = Path(str(location.get("path") or ""))
    if not path.exists():
        return value
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return value
    match = PRIVATE_KEY_PATTERN.search(text)
    return match.group(0).strip() if match else value


def _read_text_near_line(path: Path, line: int, *, radius: int = 10) -> tuple[str, int]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return "", 1
    if not lines:
        return "", 1
    start = max(0, int(line or 1) - 1 - radius)
    end = min(len(lines), int(line or 1) + radius)
    return ("\n".join(lines[start:end]) + "\n", start + 1)


def _extract_secret_values_from_text(text: str, *, kind: str) -> list[str]:
    patterns = [EMBEDDED_CREDENTIAL_URL_PATTERN, QUOTED_SECRET_ASSIGNMENT_PATTERN]
    if kind == "hardcoded_crypto_key":
        patterns = [CRYPTO_KEY_ASSIGNMENT_PATTERN]
    values: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(text):
            value = match.groupdict().get("value") or match.group(0)
            normalized = str(value).strip()
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            values.append(normalized)
    return values


def _derive_secret_items_from_vulnerabilities(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    interesting_rules = {
        "android.hardcoded_password_or_token": "embedded_credential",
        "android.hardcoded_crypto_key": "hardcoded_crypto_key",
    }
    for vulnerability in vulnerabilities:
        rule_id = str(vulnerability.get("rule_id") or "")
        kind = interesting_rules.get(rule_id)
        if not kind:
            continue
        for evidence in vulnerability.get("evidence", []):
            path = Path(str(evidence.get("path") or ""))
            if not path.exists() or not path.is_file():
                continue
            line = int(evidence.get("line") or 1)
            excerpt, base_line = _read_text_near_line(path, line)
            if not excerpt:
                continue
            values = _extract_secret_values_from_text(excerpt, kind=kind)
            for value in values:
                location_line = line
                if value in excerpt:
                    location_line = base_line + excerpt[: excerpt.index(value)].count("\n")
                key = (kind, value, str(path), location_line)
                if key in seen:
                    continue
                seen.add(key)
                items.append(
                    {
                        "kind": kind,
                        "value": value,
                        "source": "android_vuln_rules_v1",
                        "confidence": vulnerability.get("confidence", "medium"),
                        "verified": "static_evidence",
                        "note": vulnerability.get("title", rule_id),
                        "location": {"path": str(path), "line": location_line},
                    }
                )
    return items


def _collect_secret_items(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = report.get("findings", {})
    secrets = list(findings.get("candidate_secrets", []))
    derived = _derive_secret_items_from_vulnerabilities(findings.get("vulnerabilities", []))
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for item in [*secrets, *derived]:
        location = item.get("location", {}) if isinstance(item.get("location"), dict) else {}
        canonical_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or item.get("line") or 1)
        key = (
            str(item.get("kind") or ""),
            str(item.get("value") or ""),
            canonical_path,
            str(line),
        )
        if key not in merged:
            merged[key] = dict(item)
            continue
        existing = merged[key]
        sources = set(existing.get("sources", []))
        sources.add(str(existing.get("source", "unknown")))
        sources.add(str(item.get("source", "unknown")))
        existing["sources"] = sorted(source for source in sources if source)
        layers = set(existing.get("layers", []))
        layers.update(item.get("layers", []))
        existing["layers"] = sorted(layer for layer in layers if layer)
    materialized = list(merged.values())
    materialized.sort(
        key=lambda item: (
            0 if item.get("kind") == "pem_private_key" else 1,
            0 if item.get("kind") == "hardcoded_crypto_key" else 1,
            str(item.get("kind") or ""),
            str(item.get("value") or ""),
        )
    )
    return materialized


def _build_secrets_report(items: list[dict[str, Any]]) -> dict[str, Any]:
    materialized: list[dict[str, Any]] = []
    for item in items[:FINDINGS_LIMIT]:
        enriched = dict(item)
        enriched["value"] = _materialize_secret_value(item)
        enriched["owasp_mobile_top_10_2024"] = classify_secret_owasp_mobile_2024(enriched)
        materialized.append(enriched)
    return {
        "count": len(items),
        "items": materialized,
    }


def _build_findings_report(report: dict[str, Any], secret_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = report.get("findings", {})
    artifact = report.get("artifact", {})
    artifact_type = normalize_artifact_type(str(artifact.get("type") or "artifact"))
    report_items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    secret_locations = {
        (str((item.get("location", {}) or {}).get("path") or ""), int((item.get("location", {}) or {}).get("line") or 1))
        for item in secret_items
    }

    for vulnerability in findings.get("vulnerabilities", []):
        locations = [
            {
                "path": str(item.get("path") or ""),
                "line": int(item.get("line") or 1),
                "surface": str(item.get("surface") or "text"),
            }
            for item in vulnerability.get("evidence", [])
            if item.get("path")
        ]
        primary = locations[0] if locations else {"path": "", "line": 1, "surface": "text"}
        if (
            str(vulnerability.get("rule_id") or "") in SECRET_BACKED_RULE_IDS
            and (str(primary["path"]), int(primary["line"])) in secret_locations
        ):
            continue
        key = ("vulnerability", str(vulnerability.get("rule_id") or ""), f"{primary['path']}:{primary['line']}")
        if key in seen:
            continue
        seen.add(key)
        report_items.append(
            {
                "kind": "vulnerability",
                "category": "confirmed_vulnerability",
                "status": "confirmed",
                "title": str(vulnerability.get("title") or vulnerability.get("rule_id") or "Vulnerability"),
                "rule_id": str(vulnerability.get("rule_id") or ""),
                "severity": str(vulnerability.get("severity") or "medium"),
                "source": str(vulnerability.get("rule_id") or "android_vuln_rules_v1"),
                "summary": str(vulnerability.get("remediation") or ""),
                "owasp_mobile_top_10_2024": classify_vulnerability_owasp_mobile_2024(vulnerability),
                "locations": locations,
            }
        )

    for item in secret_items:
        value = _materialize_secret_value(item)
        location = item.get("location", {}) or {}
        key = ("secret", str(item.get("kind") or ""), f"{location.get('path','')}:{location.get('line',1)}:{value}")
        if key in seen:
            continue
        seen.add(key)
        report_items.append(
            {
                "kind": "secret",
                "category": "embedded_secret",
                "status": "confirmed",
                "title": str(item.get("note") or item.get("kind") or "Secret"),
                "rule_id": str(item.get("kind") or ""),
                "severity": "high" if str(item.get("kind") or "") in {"pem_private_key", "hardcoded_crypto_key"} else "medium",
                "source": str(item.get("source") or "unknown"),
                "summary": value,
                "owasp_mobile_top_10_2024": classify_secret_owasp_mobile_2024(item),
                "locations": [
                    {
                        "path": str(location.get("path") or ""),
                        "line": int(location.get("line") or 1),
                        "surface": "text",
                    }
                ],
            }
        )

    if artifact_type != "apk":
        for item in _build_actionable_network_findings(report):
            key = (
                str(item.get("kind") or ""),
                str(item.get("category") or ""),
                f"{str((item.get('locations') or [{}])[0].get('path') or '')}:{str(item.get('title') or '')}",
            )
            if key in seen:
                continue
            seen.add(key)
            report_items.append(item)

        for item in _build_sensitive_artifact_findings(report):
            key = (
                str(item.get("kind") or ""),
                str(item.get("category") or ""),
                f"{str((item.get('locations') or [{}])[0].get('path') or '')}:{str(item.get('title') or '')}",
            )
            if key in seen:
                continue
            seen.add(key)
            report_items.append(item)

        for item in _build_active_validation_findings(report):
            key = (
                str(item.get("kind") or ""),
                str(item.get("category") or ""),
                f"{str(item.get('title') or '')}:{str(item.get('status') or '')}",
            )
            if key in seen:
                continue
            seen.add(key)
            report_items.append(item)

    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    report_items.sort(
        key=lambda item: (
            severity_order.get(str(item.get("severity") or "medium"), 4),
            0 if str(item.get("status") or "") == "confirmed" else 1,
            str(item.get("kind") or ""),
            str(item.get("title") or ""),
        )
    )
    return report_items[: max(FINDINGS_LIMIT * 2, 12)]


def _build_actionable_network_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = report.get("findings", {})
    items: list[dict[str, Any]] = []
    seen_values: set[str] = set()
    for bucket in ("endpoints", "api_endpoints", "urls"):
        for raw in findings.get(bucket, []):
            value = str(raw.get("value") or "").strip()
            if not value or value in seen_values:
                continue
            candidate = _classify_actionable_network_indicator(raw)
            if not candidate:
                continue
            seen_values.add(value)
            items.append(candidate)
    return items


def _classify_actionable_network_indicator(item: dict[str, Any]) -> dict[str, Any] | None:
    value = str(item.get("value") or "").strip()
    if not value:
        return None
    parsed = urlparse(value if "://" in value else f"//{value}")
    host = (parsed.hostname or "").lower()
    if not host or host in NOISE_DOMAINS:
        return None
    combined = f"{value} {host}".lower()
    location = item.get("location", {}) or {}
    locations = [
        {
            "path": str(location.get("path") or ""),
            "line": int(location.get("line") or 1),
            "surface": str(location.get("surface") or "text"),
        }
    ]
    scheme = (parsed.scheme or "").lower()
    if scheme in {"mqtt", "mqtts", "ssl", "tcp", "wss"} or "mqtt" in combined:
        return {
            "kind": "network_finding",
            "category": "mqtt_broker",
            "status": "configuration_exposed",
            "title": "Broker MQTT o endpoint TLS configurado",
            "rule_id": "",
            "severity": "medium",
            "source": str(item.get("source") or "network_indicator"),
            "summary": f"Se detectó un candidato operativo para mensajería o transporte TLS: {value}.",
            "owasp_mobile_top_10_2024": [],
            "locations": locations,
        }
    if not any(keyword in combined for keyword in ACTIONABLE_ENDPOINT_KEYWORDS):
        return None
    return {
        "kind": "network_finding",
        "category": "endpoint_configuration",
        "status": "configuration_exposed",
        "title": "Endpoint operativo configurado",
        "rule_id": "",
        "severity": "medium",
        "source": str(item.get("source") or "network_indicator"),
        "summary": f"Se detectó un endpoint con señal operativa o de administración: {value}.",
        "owasp_mobile_top_10_2024": [],
        "locations": locations,
    }


def _build_sensitive_artifact_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    inventory = report.get("cert_keystore_inventory", []) or []
    details_by_path = {
        str(item.get("path") or ""): item for item in (report.get("pkcs12_details", []) or []) if item.get("path")
    }
    findings: list[dict[str, Any]] = []
    for item in inventory:
        path = str(item.get("path") or "")
        if not path:
            continue
        path_lower = path.lower()
        suffix = Path(path).suffix.lower()
        kind = str(item.get("kind") or "")
        classification, sensitivity = _classify_cert_inventory_item(item)
        if kind != "keystore" and sensitivity != "auth_material":
            continue
        detail = details_by_path.get(path, {})
        status = str(detail.get("status") or "discovered")
        note = str(detail.get("note") or "").strip()
        severity = "high" if any(token in path_lower for token in ("prod", "privkey", "client", "device")) else "medium"
        summary = note or f"Artefacto sensible encontrado: {Path(path).name}. Requiere revisión manual."
        category = "mtls_material" if classification == "keystore" or suffix in {".p12", ".pfx", ".jks", ".bks", ".keystore"} else "sensitive_artifact"
        findings.append(
            {
                "kind": "sensitive_artifact",
                "category": category,
                "status": status,
                "title": "Keystore o material sensible embebido",
                "rule_id": "",
                "severity": severity,
                "source": "openssl_pkcs12" if detail else "filesystem_inventory",
                "summary": summary,
                "owasp_mobile_top_10_2024": [],
                "locations": [{"path": path, "line": 1, "surface": "filesystem"}],
            }
        )
    return findings


def _build_active_validation_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    results = report.get("active_validations", []) or []
    findings: list[dict[str, Any]] = []
    for item in results:
        status = str(item.get("status") or "unknown")
        if status == "not_attempted":
            continue
        artifact = str(item.get("artifact") or "")
        locations = [{"path": artifact, "line": 1, "surface": "validation"}] if artifact else []
        findings.append(
            {
                "kind": "active_validation_result",
                "category": "active_validation_result",
                "status": status,
                "title": f"Validación activa {item.get('protocol', 'validation')}",
                "rule_id": "",
                "severity": "medium" if status in {"validated", "rejected"} else "low",
                "source": "active_validation",
                "summary": str(item.get("reason") or f"Resultado {status} sobre {item.get('target', 'unknown')}."),
                "owasp_mobile_top_10_2024": [],
                "locations": locations,
            }
        )
    return findings


def _build_owasp_mobile_top_10_summary(findings_report: list[dict[str, Any]]) -> dict[str, Any]:
    return summarize_owasp_mobile_2024(findings_report)


def _humanize_scan_error(error: Any) -> str:
    text = str(error or "").strip()
    if re.match(r"(?is)^jadx:\s*INFO\s+-\s+(?:loading|processing|progress:)", text):
        return (
            "jadx: la decompilación no terminó limpiamente; se conservaron artefactos parciales y "
            "el log crudo queda disponible en raw_results."
        )
    if len(text) > 500:
        return text[:500].rstrip() + " ...<truncated>"
    return text


def _build_limitations(scan: dict[str, Any], enrichment: dict[str, Any], *, report: dict[str, Any]) -> list[str]:
    limitations: list[str] = []
    artifact = report.get("artifact", {})
    analysis_context = str(artifact.get("analysis_context") or "").strip()
    artifact_type = normalize_artifact_type(str(artifact.get("type") or "artifact"))
    for error in scan.get("errors", []):
        limitations.append(_humanize_scan_error(error))
    limitations.extend(str(item) for item in enrichment.get("limitations", []))
    if scan.get("status") != "success":
        limitations.append("El análisis terminó en partial_success; revisar artefactos raw y errores de herramientas.")
    context_type = _artifact_type_from_user_context(analysis_context)
    if analysis_context and context_type and context_type != artifact_type:
        limitations.append(
            "El contexto declarado por el usuario sugiere un tipo de artefacto distinto al detectado por contenido; "
            "el sistema priorizó la clasificación técnica."
        )
    seen: set[str] = set()
    deduped: list[str] = []
    for item in limitations:
        if item in seen:
            continue
        seen.add(item)
        deduped.append(item)
    return deduped


def _interesting_file_category(path: str) -> str:
    lowered = path.lower()
    name = Path(path).name.lower()
    if "androidmanifest.xml" in lowered:
        return "manifest"
    if name.endswith((".pem", ".key")):
        return "private_key" if "private" in lowered or "key" in lowered else "certificate"
    if name.endswith(".xml"):
        return "service_xml"
    if name.endswith(".js"):
        return "api_js"
    if "smali" in lowered or "sources" in lowered:
        return "source_code"
    if any(part in lowered for part in ("etc/", "/etc", "config", ".ini", ".conf", ".dat")):
        return "config"
    if "embedded-elf" in lowered or name in {"be", "ba"}:
        return "embedded_elf"
    return "file"


def _collect_interesting_files(report: dict[str, Any], *, run_dir: Path) -> list[dict[str, Any]]:
    findings = report.get("findings", {})
    files: dict[str, dict[str, Any]] = {}

    def add_path(path: str, *, reason: str, category: str | None = None) -> None:
        normalized = str(path)
        if not normalized:
            return
        if normalized in files:
            if reason and reason not in files[normalized]["reason"]:
                files[normalized]["reason"] += f"; {reason}"
            return
        entry = {
            "path": normalized,
            "relative_path": _relative_to_run_dir(normalized, run_dir),
            "category": category or _interesting_file_category(normalized),
            "reason": reason,
        }
        files[normalized] = entry

    for bucket_name in ("endpoints", "api_endpoints", "candidate_secrets", "domains", "urls"):
        for item in findings.get(bucket_name, [])[:FINDINGS_LIMIT]:
            location = item.get("location", {})
            add_path(
                str(location.get("path") or ""),
                reason=f"{bucket_name}:{item.get('kind') or item.get('value')}",
            )

    for vulnerability in findings.get("vulnerabilities", [])[:FINDINGS_LIMIT]:
        for evidence in vulnerability.get("evidence", []):
            add_path(
                str(evidence.get("path") or ""),
                reason=f"vulnerability:{vulnerability.get('rule_id') or vulnerability.get('title')}",
            )

    artifact_paths = report.get("artifacts", {})
    for key in ("apkleaks_report", "gitleaks_report", "trufflehog_report", "jadx_dir", "apktool_dir"):
        if artifact_paths.get(key):
            add_path(str(artifact_paths[key]), reason=f"artifact:{key}")
    for item in report.get("cert_keystore_inventory", [])[:FINDINGS_LIMIT]:
        add_path(str(item.get("path") or ""), reason=f"artifact:{item.get('kind') or 'cert_keystore'}")
    for item in report.get("partition_inventory", [])[:FINDINGS_LIMIT]:
        add_path(str(item.get("path") or ""), reason="artifact:partition")
        add_path(str(item.get("raw_path") or ""), reason="artifact:raw_partition")
    for item in report.get("boot_artifacts", [])[:FINDINGS_LIMIT]:
        add_path(str(item.get("image") or ""), reason="artifact:boot_image")
        add_path(str(item.get("output_dir") or ""), reason="artifact:boot_extract")
    for item in report.get("apk_inventory", [])[:FINDINGS_LIMIT]:
        add_path(str(item.get("path") or ""), reason="artifact:apk_inventory")
    for item in report.get("apex_inventory", [])[:FINDINGS_LIMIT]:
        add_path(str(item.get("path") or ""), reason="artifact:apex_inventory")

    interesting = list(files.values())
    interesting.sort(key=lambda item: (item["category"], item["path"]))
    return interesting[:INTERESTING_FILES_LIMIT]


def _relative_to_run_dir(path: str, run_dir: Path) -> str | None:
    try:
        return str(Path(path).resolve().relative_to(run_dir.resolve()))
    except Exception:
        return None


def _build_highlights(
    report: dict[str, Any],
    *,
    identity: dict[str, Any],
    secrets_report: dict[str, Any],
    network_indicators: dict[str, Any],
    findings_report: list[dict[str, Any]],
    owasp_mobile_top_10: dict[str, Any],
) -> list[dict[str, Any]]:
    highlights: list[dict[str, Any]] = []
    purpose = str(identity.get("purpose") or "").strip()
    highlights.append(
        {
            "category": "identity",
            "severity": "info",
            "summary": (
                f"El artefacto se clasifica como {identity.get('classification', 'unknown')} "
                f"y corresponde a {identity.get('label', 'artefacto no identificado')}"
                + (f", con propósito probable de {purpose}." if purpose else ".")
            ),
        }
    )

    top_endpoint = next(iter(_endpoint_items(network_indicators)), None)
    if top_endpoint:
        highlights.append(
            {
                "category": "network",
                "severity": "info",
                "summary": f"Se detectó un endpoint de alta señal: {top_endpoint.get('value')}.",
            }
        )

    top_domain = next(iter(network_indicators.get("domains", [])), None)
    if top_domain:
        highlights.append(
            {
                "category": "network",
                "severity": "info",
                "summary": f"El dominio más relevante observado es {top_domain.get('value')}.",
            }
        )

    decoded_hits = report.get("findings", {}).get("decoded_hits", [])
    if decoded_hits:
        top_decoded = decoded_hits[0]
        highlights.append(
            {
                "category": "decoded_signal",
                "severity": "info",
                "summary": (
                    "Se recuperaron strings codificadas con señal útil; la primera decodificación apunta a "
                    f"{top_decoded.get('decoded_preview', 'contenido relevante')}."
                ),
            }
        )

    if secrets_report.get("count"):
        first_secret = secrets_report["items"][0]
        severity = "high" if first_secret.get("kind") == "pem_private_key" else "medium"
        highlights.append(
            {
                "category": "secret",
                "severity": severity,
                "summary": (
                    f"Se encontraron {secrets_report['count']} secretos; el primero es de tipo "
                    f"{first_secret.get('kind')} en {first_secret.get('location', {}).get('path', 'unknown')}."
                ),
            }
        )

    family = report.get("family", {})
    if family.get("family_detected"):
        highlights.append(
            {
                "category": "firmware_family",
                "severity": "info",
                "summary": (
                    f"El motor de firmware eligió la familia {family.get('family_detected')} "
                    f"con confianza {family.get('family_confidence', 'low')}."
                ),
            }
        )

    partition_inventory = report.get("partition_inventory", [])
    if partition_inventory:
        highlights.append(
            {
                "category": "filesystem",
                "severity": "info",
                "summary": f"Se inventariaron {len(partition_inventory)} particiones/imágenes asociadas al firmware.",
            }
        )

    apk_inventory = report.get("apk_inventory", [])
    if apk_inventory:
        reviewable_count = len([item for item in apk_inventory if item.get("reviewable")])
        excluded_count = len([item for item in apk_inventory if item.get("excluded_from_review")])
        highlights.append(
            {
                "category": "embedded_apps",
                "severity": "info",
                "summary": (
                    f"Se detectaron {len(apk_inventory)} APKs embebidas dentro del firmware: "
                    f"{reviewable_count} reviewables y {excluded_count} excluidas por sistema base."
                ),
            }
        )

    active_validations = report.get("active_validations", [])
    if active_validations:
        statuses = Counter(str(item.get("status") or "unknown") for item in active_validations)
        status_text = ", ".join(f"{count} {status}" for status, count in sorted(statuses.items()))
        highlights.append(
            {
                "category": "active_validation",
                "severity": "info",
                "summary": f"Se registraron validaciones condicionales: {status_text}.",
            }
        )

    vulnerabilities = [item for item in findings_report if item.get("kind") == "vulnerability"]
    if vulnerabilities:
        top_vuln = vulnerabilities[0]
        highlights.append(
            {
                "category": "vulnerability",
                "severity": top_vuln.get("severity", "medium"),
                "summary": f"Se detectó la vulnerabilidad {top_vuln.get('title', top_vuln.get('rule_id', 'unknown'))}.",
            }
        )

    categories = owasp_mobile_top_10.get("categories", [])
    if categories:
        top_category = categories[0]
        highlights.append(
            {
                "category": "owasp_mobile_top_10",
                "severity": "info",
                "summary": (
                    "La clasificación OWASP Mobile Top 10 2024 con más señal es "
                    f"{top_category.get('id')} {top_category.get('title')} ({top_category.get('count')} hallazgos)."
                ),
            }
        )

    return highlights
