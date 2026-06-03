from __future__ import annotations

from collections import Counter
from typing import Any

OWASP_MOBILE_TOP_10_2024: dict[str, str] = {
    "M1": "Improper Credential Usage",
    "M2": "Inadequate Supply Chain Security",
    "M3": "Insecure Authentication/Authorization",
    "M4": "Insufficient Input/Output Validation",
    "M5": "Insecure Communication",
    "M6": "Inadequate Privacy Controls",
    "M7": "Insufficient Binary Protections",
    "M8": "Security Misconfiguration",
    "M9": "Insecure Data Storage",
    "M10": "Insufficient Cryptography",
}

RULE_TO_OWASP_MOBILE_2024: dict[str, list[str]] = {
    "android.ace_dynamic_code_external_storage": ["M7", "M8"],
    "android.ace_third_party_package_context": ["M7", "M8"],
    "android.file_theft_via_exported_provider": ["M4", "M9"],
    "android.file_overwrite_via_exported_provider": ["M4", "M9"],
    "android.arbitrary_file_delete": ["M4", "M9"],
    "android.fake_file_path": ["M4", "M9"],
    "android.exported_component_no_guard": ["M8"],
    "android.implicit_intent_hijack_sensitive": ["M8", "M6"],
    "android.implicit_intent_hijack_nonsensitive": ["M8"],
    "android.nested_intent_forwarding": ["M4", "M8"],
    "android.exported_activity_set_result": ["M8"],
    "android.grant_uri_result_forwarding": ["M8", "M9"],
    "android.arbitrary_content_provider_access": ["M4", "M9"],
    "android.webview_xss_untrusted_url": ["M4"],
    "android.webview_javascript_enabled": ["M8"],
    "android.webview_file_access_enabled": ["M8", "M9"],
    "android.webview_file_access_from_file_urls": ["M8", "M9"],
    "android.webview_universal_access_from_file_urls": ["M8", "M9"],
    "android.webview_content_access_enabled": ["M8", "M9"],
    "android.webview_weak_host_validation": ["M4", "M5"],
    "android.insecure_fileprovider_paths": ["M8", "M9"],
    "android.dynamic_backend_override": ["M4", "M5"],
    "android.fake_http_request": ["M4", "M5"],
    "android.insecure_http": ["M5"],
    "android.insecure_host_check": ["M5"],
    "android.insecure_logging": ["M6"],
    "android.sdcard_sensitive_storage": ["M9"],
    "android.password_storage_device": ["M1", "M9"],
    "android.hardcoded_password_or_token": ["M1"],
    "android.hardcoded_crypto_key": ["M10"],
    "android.weak_hash_algorithm": ["M10"],
    "android.allow_backup_enabled": ["M8", "M9"],
    "android.exported_provider_low": ["M8"],
    "android.exported_activity_low": ["M8"],
    "android.exported_service_low": ["M8"],
}

SECRET_KIND_TO_OWASP_MOBILE_2024: dict[str, list[str]] = {
    "embedded_credential": ["M1"],
    "hardcoded_crypto_key": ["M10"],
    "pem_private_key": ["M1", "M10"],
    "generic-api-key": ["M1"],
    "generic_api_key": ["M1"],
    "jwt": ["M1"],
    "password_storage_device": ["M1", "M9"],
    "sentry-dsn": ["M1"],
    "sentry_dsn": ["M1"],
}


def normalize_owasp_mobile_2024(values: list[str]) -> list[dict[str, str]]:
    normalized: list[dict[str, str]] = []
    seen: set[str] = set()
    for code in values:
        key = str(code or "").strip().upper()
        if key not in OWASP_MOBILE_TOP_10_2024 or key in seen:
            continue
        seen.add(key)
        normalized.append({"id": key, "title": OWASP_MOBILE_TOP_10_2024[key]})
    return normalized


def classify_vulnerability_owasp_mobile_2024(vulnerability: dict[str, Any]) -> list[dict[str, str]]:
    rule_id = str(vulnerability.get("rule_id") or "").strip()
    return normalize_owasp_mobile_2024(RULE_TO_OWASP_MOBILE_2024.get(rule_id, []))


def classify_secret_owasp_mobile_2024(secret: dict[str, Any]) -> list[dict[str, str]]:
    kind = str(secret.get("kind") or "").strip().lower()
    direct = SECRET_KIND_TO_OWASP_MOBILE_2024.get(kind)
    if direct:
        return normalize_owasp_mobile_2024(direct)
    if "password" in kind or "token" in kind or "credential" in kind:
        return normalize_owasp_mobile_2024(["M1"])
    if "key" in kind or "crypto" in kind:
        return normalize_owasp_mobile_2024(["M10"])
    return []


def summarize_owasp_mobile_2024(items: list[dict[str, Any]]) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    for item in items:
        for entry in item.get("owasp_mobile_top_10_2024", []):
            if entry.get("id"):
                counts[str(entry["id"])] += 1
    ordered = []
    for code in OWASP_MOBILE_TOP_10_2024:
        if counts.get(code):
            ordered.append(
                {
                    "id": code,
                    "title": OWASP_MOBILE_TOP_10_2024[code],
                    "count": counts[code],
                }
            )
    return {
        "version": "2024",
        "framework": "OWASP Mobile Top 10",
        "categories": ordered,
    }
