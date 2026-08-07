from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from scanner_core.codex_runner import run_codex_intelligence_review, run_codex_intelligence_summary
from scanner_core.settings import DEFAULT_PLATFORM_CONFIG
from scanner_core.types import EventSink

NOISE_HOSTS = {
    "accounts.google.com",
    "android.googlesource.com",
    "appassets.androidplatform.net",
    "callstack.github.io",
    "cast.google.com",
    "cldr.unicode.org",
    "cloud.google.com",
    "code.google.com",
    "company.com",
    "cordova.apache.org",
    "creativecommons.org",
    "crbug.com",
    "curl.se",
    "dashif.org",
    "dump.es",
    "developer.android.com",
    "developer.mozilla.org",
    "developers.google.com",
    "dev.to",
    "docs.sentry.io",
    "en.wikipedia.org",
    "eclipse.org",
    "example.com",
    "exoplayer.dev",
    "fontawesome.io",
    "fontello.com",
    "fontforge.sf.net",
    "flmvofsfttop.com",
    "hori.co.uk",
    "infocenter.arm.com",
    "invertase.link",
    "issuetracker.google.com",
    "jakarta.apache.org",
    "kubernetes.io",
    "landley.net",
    "launchpad.net",
    "libusb.info",
    "maven.apache.org",
    "msupport.info",
    "nist.gov",
    "ns.apple.com",
    "ns.google.com",
    "ns.adobe.com",
    "oss.sonatype.org",
    "perfetto.dev",
    "play.google.com",
    "purl.org",
    "qthttp.apple.com.edgesuite.net",
    "remoteprovisioning.googleapis.com",
    "relaxng.org",
    "schemas.android.com",
    "scripts.sil.org",
    "semver.org",
    "sourceforge.net",
    "standards.iso.org",
    "ssl.gstatic.com",
    "streams.videolan.org",
    "supl.google.com",
    "support.google.com",
    "tribby.com",
    "www.android.com",
    "www.apache.org",
    "www.aiim.org",
    "www.color.org",
    "www.ccil.org",
    "www.eclipse.org",
    "www.google.com",
    "www.iec.ch",
    "www.jetbrains.com",
    "www.jetbrains.org",
    "www.joda.org",
    "www.kernel.org",
    "www.memtest86.com",
    "www.netflix.com",
    "www.pcfreetime.com",
    "www.rfc-editor.org",
    "www.softwarebitmaker.com",
    "www.srgb.com",
    "www.unoosa.org",
    "www.w3.org",
    "www.videolan.org",
    "xiph.org",
    "xml.org",
    "xmlpull.org",
    "yaml.org",
}

NOISE_HOST_SUFFIXES = (
    ".googlesource.com",
    ".github.io",
)

PACKAGE_NAMESPACE_PREFIXES = (
    "android.",
    "android.support.",
    "androidx.",
    "appstatemodule.",
    "channellogger.",
    "com.android.",
    "com.facebook.",
    "com.google.",
    "io.grpc.",
    "java.",
    "javax.",
    "kotlin.",
    "okhttp3.",
    "org.apache.",
    "org.joda.",
    "org.w3c.",
)

CODE_NAMESPACE_PATH_HINTS = (
    "/sources/",
    "/smali",
    ".java",
    ".kt",
    ".smali",
)

DOC_URL_MARKERS = (
    "/apidocs/",
    "/blob/master/",
    "/design/glossary",
    "/docs/",
    "/guides/",
    "/issues/",
    "/licenses/",
    "/reference/",
    "/wiki/",
    "license-2.0",
    "semantic versioning",
)

DEVTOOL_URL_MARKERS = (
    "/debugger-proxy",
    "/inspector/device",
    "/launch-js-devtools",
    "/open-debugger",
)

OAUTH_SCOPE_MARKERS = (
    "www.googleapis.com/auth/",
    "oauth2.googleapis.com/tokeninfo",
)

NETWORK_ACTION_HINTS = {
    "admin",
    "api",
    "auth",
    "backend",
    "broker",
    "device",
    "download",
    "forward",
    "login",
    "mqtt",
    "oauth",
    "ota",
    "panel",
    "portal",
    "registry",
    "revoke",
    "server",
    "sota",
    "token",
    "update",
}

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE")
HTTP_HEADER_NAMES = (
    "Host",
    "Content-Type",
    "Authorization",
    "Accept",
    "User-Agent",
    "Upgrade",
    "Connection",
    "Origin",
    "Cookie",
    "Accept-Encoding",
    "Transfer-Encoding",
)
WEBSOCKET_HEADER_PREFIX = "Sec-WebSocket-"
HTTP_REQUEST_LINE_PATTERN = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+([^\s]+)\s+HTTP/1\.[01]\b",
    re.IGNORECASE,
)
RELATIVE_ENDPOINT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(/(?:[A-Za-z0-9._~%:-]+(?:/[A-Za-z0-9._~%:-]+)*)/?(?:\?[^\s'\"<>`]+)?)"
)
MQTT_TOPIC_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9._+-]+/){1,}[A-Za-z0-9._+#*-]*/?\b"
)
HOST_HEADER_PATTERN = re.compile(r"\bHost\s*:\s*([^\s]+)", re.IGNORECASE)
BASE_URL_PATTERN = re.compile(r"\bbase[_-]?url\b\s*[:=]\s*([^\s'\"<>`]+)", re.IGNORECASE)
QUERY_KEY_PATTERN = re.compile(r"[?&]([A-Za-z0-9_.-]{2,})=")
JSON_KEY_PATTERN = re.compile(r'"([A-Za-z0-9_.-]{2,40})"\s*:')
INTELLIGENCE_BUCKETS = ("domains", "urls", "endpoints", "ips", "secrets")
CLEANED_INPUT_BUCKETS = ("domains", "urls", "endpoints")
SOURCE_FILTER_BUCKETS = ("domains", "urls", "endpoints", "ips", "secrets")

SOURCE_FILTER_HARD_PATH_MARKERS = (
    "/readable/rootfs/system/etc/security/cacerts/",
    "/readable/rootfs/system/etc/security/cacerts_google/",
    "/readable/rootfs-mounts/system/etc/security/cacerts/",
    "/readable/rootfs-mounts/system/etc/security/cacerts_google/",
    "/readable/rootfs/odm/etc/selinux/",
    "/readable/rootfs/vendor/etc/selinux/",
    "/readable/rootfs/product/etc/selinux/",
    "/readable/rootfs-mounts/odm/etc/selinux/",
    "/readable/rootfs-mounts/vendor/etc/selinux/",
    "/readable/rootfs-mounts/product/etc/selinux/",
    "/readable/rootfs/system/usr/hyphen-data/",
    "/readable/rootfs-mounts/system/usr/hyphen-data/",
    "/readable/rootfs/system/fonts/",
    "/readable/rootfs-mounts/system/fonts/",
    "/readable/rootfs/system/framework/",
    "/readable/rootfs-mounts/system/framework/",
    "/readable/rootfs/system/apex/",
    "/readable/rootfs-mounts/system/apex/",
    "/readable/rootfs/system/etc/selinux/",
    "/readable/rootfs-mounts/system/etc/selinux/",
    "/readable/rootfs/system/etc/preloaded-classes",
    "/readable/rootfs-mounts/system/etc/preloaded-classes",
    "/readable/rootfs/system_dlkm/lib/modules/",
    "/readable/rootfs/vendor_dlkm/lib/modules/",
    "/readable/rootfs-mounts/system_dlkm/lib/modules/",
    "/readable/rootfs-mounts/vendor_dlkm/lib/modules/",
)

SOURCE_FILTER_PLATFORM_PATH_MARKERS = (
    "/readable/rootfs/system/lib/",
    "/readable/rootfs/system/lib64/",
    "/readable/rootfs/system/bin/",
    "/readable/rootfs-mounts/system/lib/",
    "/readable/rootfs-mounts/system/lib64/",
    "/readable/rootfs-mounts/system/bin/",
)

SOURCE_FILTER_REFERENCE_PATH_MARKERS = (
    "/google/api/",
    "/google/cloud/",
    "/google/logging/",
    "/google/longrunning/",
    "/google/protobuf/",
    "/google/rpc/",
    "/google/type/",
    "/firebase/perf/",
    "/meta-inf/maven/",
    "/meta-inf/kotlin",
    "/kotlin/",
    "/org/jetbrains/",
    "/com/google/protobuf/",
    "/phonenumbers/carrier/data/",
    "/telephony-common.jar",
    "/keylayout/",
)

SOURCE_FILTER_REFERENCE_FILE_MARKERS = (
    "/bundle.properties",
    "/about.html",
    "/pom.xml",
    "/pom.properties",
    "/license",
    "/notice",
    "/readme",
)

SOURCE_FILTER_KNOWN_PLATFORM_ELF_NAMES = (
    "libamffmpeg",
    "libandroid_runtime",
    "libart",
    "libavcodec",
    "libavformat",
    "libavutil",
    "libbase",
    "libbinder",
    "libc",
    "libdl",
    "libegl",
    "libgles_mali",
    "libglesv1_cm",
    "libglesv2",
    "libhwui",
    "libclearkeycasplugin",
    "liblog",
    "libm",
    "libmedia",
    "libskia",
    "libsqlite",
    "libstagefright",
    "libswresample",
    "libswscale",
    "libvulkan",
    "subtitleserver",
)

SOURCE_FILTER_KNOWN_SYSTEM_BIN_NAMES = (
    "adbd",
    "app_process",
    "bootanimation",
    "debuggerd",
    "dex2oat",
    "dnsmasq",
    "dumpsys",
    "idmap",
    "init",
    "installd",
    "ip",
    "iptables",
    "logcat",
    "logd",
    "mdnsd",
    "netd",
    "ping",
    "ping6",
    "run-as",
    "servicemanager",
    "simpleperf",
    "surfaceflinger",
    "tc",
    "subtitleserver",
    "toybox",
    "update_engine_sideload",
    "uiautomator",
    "webview_zygote",
    "zygote",
)

SOURCE_FILTER_EXCLUDED_APK_PACKAGE_PREFIXES = (
    "com.android.",
    "com.google.",
    "com.amazon.",
    "com.netflix.",
)
SOURCE_FILTER_EXCLUDED_APK_PACKAGES = ("android",)
SOURCE_FILTER_EXCLUDED_APK_NAME_MARKERS = (
    "androidmediashell",
    "atvaxel",
    "google",
    "netflix",
    "phonesky",
    "primevideo",
    "youtube",
)

SOURCE_INTEREST_KEYWORDS = (
    "acs",
    "agent",
    "api",
    "authorization",
    "base_url",
    "broker",
    "clientid",
    "cloud",
    "content-type",
    "cwmp",
    "device",
    "download",
    "host:",
    "http://",
    "https://",
    "iot",
    "login",
    "mq_port",
    "mq_url",
    "mqtt",
    "mqtt://",
    "mqtts://",
    "oauth",
    "ota",
    "password",
    "provision",
    "register",
    "registry",
    "server=",
    "sota",
    "ssl://",
    "tcp://",
    "telemetry",
    "token",
    "topic",
    "update",
    "upgrade: websocket",
    "wss://",
    "ws://",
)

PRESERVED_PUBLIC_TEST_HOSTS = {
    "cwip-shaka-proxy.appspot.com",
    "proxy.uat.widevine.com",
    "vastsynthesizer.appspot.com",
}

PRESERVED_OPERATIONAL_PUBLIC_HOSTS = {
    "storage.googleapis.com",
}

PRESERVED_OPERATIONAL_PUBLIC_SUFFIXES = (
    ".amazonaws.com",
    ".appspot.com",
    ".googleapis.com",
)

PLACEHOLDER_DOMAINS = {
    "com.example.app",
    "example.com",
    "mycomp.test.com",
    "proxy.example.com",
}

DOCUMENTATION_REFERENCE_HOSTS = {
    "docs.rs",
    "purl.oclc.org",
    "pubs.opengroup.org",
    "relaxng.org",
    "type.googleapis.com",
    "www.ascc.net",
    "www.color.org",
    "www.gnu.org",
    "www.oasis-open.org",
    "www.tensorflow.org",
}

DEMO_MEDIA_HOSTS = {
    "downloads.webmproject.org",
    "ipv4.bouygues.testdebit.info",
    "vod.leasewebcdn.com",
}

DEMO_MEDIA_VALUE_MARKERS = (
    "downloads.webmproject.org/",
    "exoplayer-test-media",
    "external/ad_rule_samples",
    "external/single_ad_samples",
    "shaka-demo-assets/",
    "testdebit",
    "vod.leasewebcdn.com/",
    "wvmedia/",
)

DOCUMENTATION_VALUE_MARKERS = (
    "/committees/entity/release/",
    "/dsdl/schematron",
    "/guide/ops_",
    "/lite/guide/",
    "/manual/",
    "/ns/structure/",
    "/onlinepubs/",
    "/software/libc/bugs.html",
    "/xsd/",
)

MQTT_TOPIC_MAX_LENGTH = 160
MQTT_TOPIC_MAX_SEGMENT_LENGTH = 64
MQTT_TOPIC_OPERATIONAL_TOKENS = (
    "agent",
    "agents",
    "broker",
    "command",
    "commands",
    "device",
    "devices",
    "event",
    "events",
    "metric",
    "metrics",
    "mqtt",
    "publish",
    "registry",
    "registries",
    "status",
    "subscribe",
    "telemetry",
    "topic",
    "topics",
)
MQTT_TOPIC_CODE_PREFIXES = {
    "android",
    "androidx",
    "com",
    "dalvik",
    "external",
    "frameworks",
    "java",
    "javax",
    "kotlin",
    "kotlinx",
    "libcore",
    "org",
    "prebuilts",
    "rust",
    "sun",
}
MQTT_TRACE_EVENT_PREFIXES = (
    "events/",
    "tracing/events/",
    "tracing/instances/",
)
MQTT_NON_OPERATIONAL_PATH_PREFIXES = (
    "brand/product/device",
    "config/usb_gadget/",
    "firmware/devicetree/",
    "kernel/time/",
    "per-buffer/",
    "per-device/",
    "per-exporter/",
)
MQTT_CODE_REFERENCE_PREFIXES = (
    "bootable/recovery/",
    "frameworks/",
    "packages/modules/",
    "prebuilts/",
    "system/extras/",
    "system/security/",
)
MQTT_DOCUMENTATION_PREFIXES = (
    "infocenter.arm.com/",
    "ns.adobe.com/",
    "ns.google.com/",
    "source.android.com/",
)

PUBLIC_CERT_SECRET_KINDS = {
    "certificate",
    "cert",
    "integrity_certificate",
    "x509_certificate",
    "pem_certificate",
    "public_ca",
}
SENSITIVE_SECRET_KINDS = {
    "api_key",
    "cert_keystore_password",
    "client_secret",
    "decrypt_key",
    "encrypted_api_key",
    "encrypted_client_keystore",
    "jwt",
    "keystore",
    "keystore_passphrase",
    "password",
    "pem_private_key",
    "plaintext_api_key_file",
    "private_key",
    "private_key_material",
    "secret_file",
    "token",
}
OPERATIONAL_CONTEXT_EXTRA_KEYS = (
    "config_context",
    "config_group_id",
    "environment_hint",
    "operational_correlation",
    "usage_evidence",
    "auth_material_refs",
    "config_keys",
)


def _artifact_type_for_codex(artifact_type: str) -> str:
    return artifact_type if artifact_type in {"apk", "firmware", "elf"} else "binary"


def _strip_json_fences(text: str) -> str:
    cleaned = str(text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _safe_json_object(text: str) -> dict[str, Any] | None:
    cleaned = _strip_json_fences(text)
    if not cleaned:
        return None
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _build_shared_payload(report: dict[str, Any], analysis: dict[str, Any]) -> dict[str, Any]:
    artifact = report.get("artifact", {}) or {}
    identity = analysis.get("identity", {}) or {}
    return {
        "artifact": {
            "name": str(
                artifact.get("artifact_name")
                or identity.get("label")
                or Path(str(artifact.get("path") or "artifact")).name
            ),
            "type": str(artifact.get("type") or "artifact"),
            "analysis_context": str(artifact.get("analysis_context") or ""),
        },
        "identity": {
            "label": str(identity.get("label") or ""),
            "classification": str(identity.get("classification") or "unknown"),
            "confidence": str(identity.get("confidence") or "low"),
            "vendor": str(identity.get("vendor") or ""),
            "model": str(identity.get("model") or ""),
            "purpose": str(identity.get("purpose") or ""),
        },
    }


def _observable_summary_counts(report: dict[str, Any]) -> dict[str, int]:
    summary = report.get("observable_summary", {}) or {}
    return {
        "total_observables": int(summary.get("total_observables") or 0),
        "domains_count": int(summary.get("domains_count") or 0),
        "urls_count": int(summary.get("urls_count") or 0),
        "endpoints_count": int(summary.get("endpoints_count") or summary.get("api_endpoints_count") or 0),
        "ips_count": int(summary.get("ips_count") or 0),
        "secrets_count": int(summary.get("secrets_count") or 0),
    }


def _load_jsonl(path: str) -> list[dict[str, Any]]:
    if not path:
        return []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    items: list[dict[str, Any]] = []
    for raw_line in lines:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            items.append(payload)
    return items


def _observable_cleaning_policy(config: dict[str, Any]) -> dict[str, Any]:
    default_policy = dict(
        ((DEFAULT_PLATFORM_CONFIG.get("intelligence") or {}).get("observable_cleaning") or {})
    )
    override_policy = dict((((config.get("intelligence") or {}).get("observable_cleaning")) or {}))
    merged = {**default_policy, **override_policy}
    apply_to_buckets = {
        str(item).strip()
        for item in list(merged.get("apply_to_buckets") or CLEANED_INPUT_BUCKETS)
        if str(item).strip()
    }
    compiled_patterns: list[re.Pattern[str]] = []
    for pattern in list(merged.get("ignore_domain_patterns") or []):
        try:
            compiled_patterns.append(re.compile(str(pattern), re.IGNORECASE))
        except re.error:
            continue
    compiled_value_patterns: list[re.Pattern[str]] = []
    for pattern in list(merged.get("ignore_value_patterns") or []):
        try:
            compiled_value_patterns.append(re.compile(str(pattern), re.IGNORECASE))
        except re.error:
            continue
    return {
        "enabled": bool(merged.get("enabled", True)),
        "apply_to_buckets": apply_to_buckets,
        "ignore_exact_domains": {
            str(item).strip().lower()
            for item in list(merged.get("ignore_exact_domains") or [])
            if str(item).strip()
        },
        "ignore_domain_patterns": [str(item) for item in list(merged.get("ignore_domain_patterns") or [])],
        "compiled_ignore_domain_patterns": compiled_patterns,
        "ignore_value_patterns": [str(item) for item in list(merged.get("ignore_value_patterns") or [])],
        "compiled_ignore_value_patterns": compiled_value_patterns,
    }


def _observable_source_filter_policy(config: dict[str, Any]) -> dict[str, Any]:
    default_policy = dict(
        ((DEFAULT_PLATFORM_CONFIG.get("intelligence") or {}).get("observable_source_filtering") or {})
    )
    override_policy = dict((((config.get("intelligence") or {}).get("observable_source_filtering")) or {}))
    merged = {**default_policy, **override_policy}
    apply_to_buckets = {
        str(item).strip()
        for item in list(merged.get("apply_to_buckets") or SOURCE_FILTER_BUCKETS)
        if str(item).strip()
    }
    return {
        "enabled": bool(merged.get("enabled", True)),
        "apply_to_buckets": apply_to_buckets,
        "hard_path_markers": tuple(
            str(item).strip().replace("\\", "/").lower()
            for item in list(merged.get("hard_path_markers") or SOURCE_FILTER_HARD_PATH_MARKERS)
            if str(item).strip()
        ),
        "platform_path_markers": tuple(
            str(item).strip().replace("\\", "/").lower()
            for item in list(merged.get("platform_path_markers") or SOURCE_FILTER_PLATFORM_PATH_MARKERS)
            if str(item).strip()
        ),
        "reference_path_markers": tuple(
            str(item).strip().replace("\\", "/").lower()
            for item in list(merged.get("reference_path_markers") or SOURCE_FILTER_REFERENCE_PATH_MARKERS)
            if str(item).strip()
        ),
        "reference_file_markers": tuple(
            str(item).strip().replace("\\", "/").lower()
            for item in list(merged.get("reference_file_markers") or SOURCE_FILTER_REFERENCE_FILE_MARKERS)
            if str(item).strip()
        ),
        "known_platform_elf_names": {
            str(item).strip().lower()
            for item in list(merged.get("known_platform_elf_names") or SOURCE_FILTER_KNOWN_PLATFORM_ELF_NAMES)
            if str(item).strip()
        },
        "known_system_bin_names": {
            str(item).strip().lower()
            for item in list(merged.get("known_system_bin_names") or SOURCE_FILTER_KNOWN_SYSTEM_BIN_NAMES)
            if str(item).strip()
        },
        "excluded_apk_package_prefixes": tuple(
            str(item).strip().lower()
            for item in list(merged.get("excluded_apk_package_prefixes") or SOURCE_FILTER_EXCLUDED_APK_PACKAGE_PREFIXES)
            if str(item).strip()
        ),
        "excluded_apk_packages": {
            str(item).strip().lower()
            for item in list(merged.get("excluded_apk_packages") or SOURCE_FILTER_EXCLUDED_APK_PACKAGES)
            if str(item).strip()
        },
        "excluded_apk_name_markers": tuple(
            str(item).strip().lower()
            for item in list(merged.get("excluded_apk_name_markers") or SOURCE_FILTER_EXCLUDED_APK_NAME_MARKERS)
            if str(item).strip()
        ),
        "interest_keywords": tuple(
            str(item).strip().lower()
            for item in list(merged.get("interest_keywords") or SOURCE_INTEREST_KEYWORDS)
            if str(item).strip()
        ),
    }


def _normalize_source_path_text(path: str | None) -> str:
    return str(path or "").replace("\\", "/").lower()


def _observable_source_path(item: dict[str, Any]) -> str:
    primary_location = item.get("primary_location")
    if isinstance(primary_location, dict) and str(primary_location.get("path") or "").strip():
        return str(primary_location.get("path") or "")
    location = item.get("location")
    if isinstance(location, dict) and str(location.get("path") or "").strip():
        return str(location.get("path") or "")
    return str(item.get("source_path") or "")


def _observable_text_for_source_filter(item: dict[str, Any]) -> str:
    parts = [
        str(item.get("normalized_value") or ""),
        str(item.get("raw_value") or ""),
        str(item.get("value") or ""),
        str(item.get("evidence_snippet") or ""),
        str(item.get("source_layer") or ""),
        str(item.get("tool_or_detector") or ""),
    ]
    snippet = item.get("snippet")
    if isinstance(snippet, dict):
        parts.append(str(snippet.get("text") or ""))
    primary_location = item.get("primary_location")
    if isinstance(primary_location, dict):
        primary_snippet = primary_location.get("snippet")
        if isinstance(primary_snippet, dict):
            parts.append(str(primary_snippet.get("text") or ""))
    return "\n".join(part for part in parts if part).lower()


def _source_component_name_from_embedded_elf(path: str) -> str:
    match = re.search(r"/embedded-elf/([^/]+)/", path)
    if not match:
        return ""
    component = match.group(1).lower()
    return re.sub(r"^\d+-", "", component)


def _source_basename_without_suffix(path: str) -> str:
    value = Path(path).name.lower()
    for suffix in (".txt", ".json", ".apk", ".so", ".bin"):
        if value.endswith(suffix):
            value = value[: -len(suffix)]
            break
    return value


def _source_context_path(path: str) -> str:
    for marker in ("/readable/", "/script-results/"):
        index = path.find(marker)
        if index >= 0:
            return path[index:]
    return path


def _source_has_interest_signal(
    bucket: str,
    item: dict[str, Any],
    path: str,
    policy: dict[str, Any],
) -> bool:
    secret_kind = str(item.get("secret_kind") or item.get("kind") or "").lower()
    if bucket == "secrets" and secret_kind in SENSITIVE_SECRET_KINDS:
        return True
    haystack = f"{_source_context_path(path)}\n{_observable_text_for_source_filter(item)}"
    if any(keyword in haystack for keyword in tuple(policy.get("interest_keywords") or ())):
        return True
    return False


def _source_has_vendor_marker(path: str, policy: dict[str, Any]) -> bool:
    context_path = _source_context_path(path)
    return any(keyword in context_path for keyword in tuple(policy.get("interest_keywords") or ()))


def _source_is_reference_artifact(path: str, policy: dict[str, Any]) -> bool:
    context_path = _source_context_path(path)
    if any(marker in context_path for marker in tuple(policy.get("reference_path_markers") or ())):
        return True
    return any(marker in context_path for marker in tuple(policy.get("reference_file_markers") or ()))


def _host_from_observable(item: dict[str, Any]) -> str:
    value = str(item.get("normalized_value") or item.get("raw_value") or item.get("value") or "").strip()
    if not value:
        return ""
    parsed = urlparse(value if "://" in value else f"https://{value}")
    return str(parsed.hostname or value).strip().lower().rstrip(".")


def _host_is_ca_reference(host: str) -> bool:
    normalized = str(host or "").strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized.startswith(("crl.", "ocsp.")):
        return True
    return any(
        marker in normalized
        for marker in (
            "certigna",
            "comodoca",
            "comodo.net",
            "d-trust",
            "dhimyotis",
            "entrust",
            "globalsign",
            "public-trust",
            "securetrust",
            "trustcenter",
            "usertrust",
            "verisign",
            "xrampsecurity",
        )
    )


def _observable_is_certificate_reference(item: dict[str, Any], path: str) -> bool:
    host = _host_from_observable(item)
    if not _host_is_ca_reference(host):
        return False
    context = f"{_source_context_path(path)}\n{_observable_text_for_source_filter(item)}"
    return any(
        marker in context
        for marker in (
            "/cacerts/",
            "/cacerts_google/",
            "certificate",
            "issuer:",
            "ocsp",
            "crl",
            "signature algorithm",
            "full name: uri:",
        )
    )


def _apk_inventory_entry_is_excluded(entry: dict[str, Any], policy: dict[str, Any]) -> bool:
    if bool(entry.get("excluded_from_review")):
        return True
    if entry.get("reviewable") is False:
        return True
    classification = str(entry.get("classification") or "").strip().lower()
    if classification in {"aosp_core", "google_base", "third_party_base", "platform_base"}:
        return True
    package_name = str(entry.get("package_name") or "").strip().lower()
    if package_name in set(policy.get("excluded_apk_packages") or set()):
        return True
    return any(package_name.startswith(prefix) for prefix in tuple(policy.get("excluded_apk_package_prefixes") or ()))


def _source_matches_apk_entry(path: str, entry: dict[str, Any]) -> bool:
    candidates = [
        _normalize_source_path_text(str(entry.get("path") or "")),
        _normalize_source_path_text(str(entry.get("relative_path") or "")),
    ]
    name = str(entry.get("name") or "").strip().lower()
    stem = name[:-4] if name.endswith(".apk") else Path(name).stem.lower()
    for candidate in candidates:
        if candidate and (candidate in path or path.endswith(candidate)):
            return True
    if stem and (f"/{stem}/" in path or f"/{stem}.apk" in path):
        return True
    return False


def _source_from_excluded_apk_reason(report: dict[str, Any], path: str, policy: dict[str, Any]) -> str:
    inventory = report.get("apk_inventory") or []
    if isinstance(inventory, list):
        for entry in inventory:
            if not isinstance(entry, dict):
                continue
            if _source_matches_apk_entry(path, entry) and _apk_inventory_entry_is_excluded(entry, policy):
                return "excluded_apk_policy"
    if "/readable/rootfs/" in path and ("/app/" in path or "/priv-app/" in path):
        if any(marker in path for marker in tuple(policy.get("excluded_apk_name_markers") or ())):
            return "excluded_apk_name_marker"
    return ""


def _looks_like_c_struct_or_symbol_domain(item: dict[str, Any]) -> bool:
    value = str(item.get("normalized_value") or item.get("raw_value") or item.get("value") or "").strip().lower()
    if not value or "." not in value:
        return False
    snippet = _observable_text_for_source_filter(item)
    if "->" in snippet and re.search(rf"\b[a-z_][a-z0-9_]*\s*->\s*{re.escape(value)}(?:[_\w]|\b)", snippet):
        return True
    if re.search(rf"\b{re.escape(value)}_(?:count|size|len|index|ptr)\b", snippet):
        return True
    return False


def _looks_like_namespace_or_platform_property_domain(item: dict[str, Any]) -> bool:
    value = str(item.get("normalized_value") or item.get("raw_value") or item.get("value") or "").strip().lower()
    if not value or "." not in value:
        return False
    if value.startswith(
        (
            "android.",
            "androidx.",
            "com.android.",
            "com.google.android.",
            "debug.",
            "llvm.",
            "persist.vendor.",
            "ro.vendor.",
            "vendor.",
        )
    ):
        return True
    snippet = _observable_text_for_source_filter(item)
    if f"package {value}" in snippet or f"import {value}" in snippet:
        return True
    if "u:object_r:" in snippet and value.startswith(("ro.", "persist.", "vendor.")):
        return True
    if value.endswith(".info") and any(marker in snippet for marker in ("logger", "report", "metadata", "codec")):
        return True
    return False


def _source_is_known_platform_executable(path: str, policy: dict[str, Any]) -> bool:
    component = _source_component_name_from_embedded_elf(path)
    if component and component in set(policy.get("known_platform_elf_names") or set()):
        return True
    if component and component in set(policy.get("known_system_bin_names") or set()):
        return True
    basename = _source_basename_without_suffix(path)
    return basename in set(policy.get("known_platform_elf_names") or set()) or basename in set(
        policy.get("known_system_bin_names") or set()
    )


def _observable_source_filter_reason(
    bucket: str,
    item: dict[str, Any],
    report: dict[str, Any],
    config: dict[str, Any],
) -> str:
    policy = _observable_source_filter_policy(config)
    if not bool(policy.get("enabled", True)) or bucket not in set(policy.get("apply_to_buckets") or set()):
        return ""
    path = _normalize_source_path_text(_observable_source_path(item))
    secret_kind = str(item.get("secret_kind") or item.get("kind") or "").lower()

    hard_path_markers = tuple(policy.get("hard_path_markers") or ())
    if any(marker in path for marker in hard_path_markers):
        if bucket == "secrets":
            if secret_kind in SENSITIVE_SECRET_KINDS:
                return ""
            if secret_kind not in PUBLIC_CERT_SECRET_KINDS:
                return ""
            return "platform_public_certificate_store"
        return "platform_reference_artifact"

    excluded_apk_reason = _source_from_excluded_apk_reason(report, path, policy)
    if excluded_apk_reason:
        return excluded_apk_reason

    if bucket in {"domains", "urls", "endpoints"} and _observable_is_certificate_reference(item, path):
        return "platform_public_certificate_store"

    if bool(item.get("operational_correlation")):
        return ""
    if bucket == "secrets" and secret_kind in SENSITIVE_SECRET_KINDS:
        return ""
    if bucket == "secrets" and secret_kind not in PUBLIC_CERT_SECRET_KINDS:
        return ""

    if bucket in {"domains", "urls", "endpoints"} and _source_is_reference_artifact(path, policy):
        return "library_or_api_reference_artifact"

    if bucket == "domains" and _looks_like_c_struct_or_symbol_domain(item):
        return "code_symbol_domain_token"

    if _source_is_known_platform_executable(path, policy) and not _source_has_vendor_marker(path, policy):
        return "known_android_platform_executable"

    platform_path_markers = tuple(policy.get("platform_path_markers") or ())
    if any(marker in path for marker in platform_path_markers):
        if _source_has_interest_signal(bucket, item, path, policy):
            return ""
        return "android_platform_source_path"

    return ""


def _cleaned_observable_bucket_path(raw_path: str, bucket_name: str) -> Path:
    raw_file = Path(raw_path)
    return raw_file.with_name(f"{bucket_name}_cleaned.jsonl")


def _observable_candidate_host(bucket_name: str, item: dict[str, Any]) -> str:
    value = str(
        item.get("normalized_value")
        or item.get("raw_value")
        or item.get("value")
        or ""
    ).strip()
    if not value:
        return ""
    if bucket_name == "domains":
        parsed = urlparse(value if "://" in value else f"https://{value}")
        return str(parsed.hostname or value).strip().lower()
    if bucket_name == "endpoints":
        parsed = urlparse(value if "://" in value else value)
        host = str(parsed.hostname or "").strip().lower()
        if host:
            return host
        if value.startswith("/"):
            first_segment = value.lstrip("/").split("/", 1)[0]
            if re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,63}(?::\d+)?", first_segment):
                return first_segment.rsplit(":", 1)[0].lower()
        return ""
    parsed = urlparse(value)
    return str(parsed.hostname or "").strip().lower()


def _is_observable_cleaning_match(host: str, policy: dict[str, Any]) -> bool:
    normalized_host = str(host or "").strip().lower()
    if not normalized_host:
        return False
    if normalized_host in set(policy.get("ignore_exact_domains") or set()):
        return True
    for pattern in list(policy.get("compiled_ignore_domain_patterns") or []):
        if pattern.search(normalized_host):
            return True
    return False


def _observable_value(item: dict[str, Any]) -> str:
    return str(
        item.get("normalized_value")
        or item.get("raw_value")
        or item.get("value")
        or ""
    ).strip()


def _normalized_observable_host(bucket_name: str, value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if bucket_name == "domains":
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        return str(parsed.hostname or raw).strip().lower().rstrip(".")
    if raw.startswith("/") and "://" not in raw:
        first_segment = raw.lstrip("/").split("/", 1)[0]
        if re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,63}(?::\d+)?", first_segment):
            return first_segment.rsplit(":", 1)[0].lower().rstrip(".")
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    return str(parsed.hostname or "").strip().lower().rstrip(".")


def _value_noise_haystack(item: dict[str, Any]) -> str:
    return "\n".join(
        part
        for part in (
            _observable_value(item),
            str(item.get("evidence_snippet") or ""),
            str(((item.get("snippet") or {}).get("text")) if isinstance(item.get("snippet"), dict) else ""),
            str(item.get("source_path") or ""),
        )
        if part
    ).lower()


def _is_platform_namespace_value(value: str) -> bool:
    lowered = str(value or "").strip().lower()
    if not lowered:
        return False
    if lowered.startswith(
        (
            "android.",
            "androidx.",
            "com.android.",
            "com.google.android.",
            "debug.",
            "llvm.",
            "persist.vendor.",
            "ro.vendor.",
            "vendor.",
        )
    ):
        return True
    if re.fullmatch(r"dvb\d+\.ca", lowered):
        return True
    if re.fullmatch(r"[a-z0-9_-]+\.hardware\..*\.info", lowered):
        return True
    return False


def _endpoint_value_looks_like_symbol_blob(value: str) -> bool:
    candidate = str(value or "").strip()
    if len(candidate) > MQTT_TOPIC_MAX_LENGTH:
        return True
    segments = [segment for segment in candidate.split("/") if segment]
    if any(len(segment) > MQTT_TOPIC_MAX_SEGMENT_LENGTH for segment in segments):
        return True
    if len(candidate) > 80 and re.search(r"[a-z][A-Z][A-Za-z]{12,}", candidate):
        return True
    return False


def _endpoint_value_looks_like_code_path(value: str) -> bool:
    raw = str(value or "").strip()
    lowered = raw.lower()
    if re.match(r"^[A-Za-z0-9]{0,3}L[A-Za-z][A-Za-z0-9_]*/", raw):
        return True
    if re.match(r"^\d*l(?:android|androidx|com|org|java|javax|dalvik)/", lowered):
        return True
    segments = [segment for segment in lowered.split("/") if segment]
    if not segments:
        return False
    if segments[0] in MQTT_TOPIC_CODE_PREFIXES:
        return True
    return len(segments) >= 3 and segments[0] in {"android", "androidx", "com", "org", "java", "javax", "kotlin"}


def _endpoint_value_looks_like_non_operational_path(value: str) -> bool:
    raw = str(value or "").strip()
    lowered = raw.lower()
    if lowered.startswith(MQTT_TRACE_EVENT_PREFIXES):
        return True
    if lowered.startswith(MQTT_NON_OPERATIONAL_PATH_PREFIXES):
        return True
    if lowered.startswith(MQTT_CODE_REFERENCE_PREFIXES) or "system/security/" in lowered:
        return True
    if re.fullmatch(r"[a-z0-9]+s/device/driver", lowered):
        return True
    if re.search(r"\.(?:c|cc|cpp|cxx|h|hpp|proto|rs)(?:$|[A-Z_/.-])", raw):
        return True
    return False


def _endpoint_value_looks_like_domain_path_topic(value: str, item: dict[str, Any]) -> bool:
    lowered = str(value or "").strip().lower()
    if "://" in lowered or lowered.startswith("/"):
        return False
    endpoint_shape = str(item.get("endpoint_shape") or "").strip().lower()
    protocol_hint = str(item.get("protocol_hint") or "").strip().lower()
    if endpoint_shape != "topic" and protocol_hint != "mqtt":
        return False
    first_segment = lowered.split("/", 1)[0]
    return bool(re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,63}(?::\d+)?", first_segment))


def _endpoint_value_noise_reason(value: str, item: dict[str, Any]) -> str:
    lowered = str(value or "").strip().lower()
    if not lowered:
        return ""
    if lowered.startswith(MQTT_DOCUMENTATION_PREFIXES):
        return "documentation_reference"
    if _endpoint_value_looks_like_domain_path_topic(lowered, item):
        return "not_mqtt_topic"
    if _endpoint_value_looks_like_non_operational_path(value):
        return "non_operational_system_source"
    if _endpoint_value_looks_like_symbol_blob(lowered):
        return "symbol_blob"
    if _endpoint_value_looks_like_code_path(value):
        return "platform_namespace"
    if lowered.endswith((".html", ".htm", ".md", ".rst")) and "://" not in lowered:
        return "documentation_reference"
    if "/" in lowered and "://" not in lowered and not lowered.startswith("/"):
        segments = [segment for segment in lowered.split("/") if segment]
        haystack = _value_noise_haystack(item)
        has_operational_token = any(token in lowered for token in MQTT_TOPIC_OPERATIONAL_TOKENS)
        has_mqtt_context = bool(re.search(r"\b(?:mqtt|publish|subscribe|unsubscribe|input_topics|mq_url|mq_port|broker|topic)\b|ssl://", haystack))
        if len(segments) < 2 or len(segments[0]) < 2 or (not has_operational_token and not has_mqtt_context):
            return "weak_mqtt_topic"
    return ""


def _observable_builtin_cleaning_reason(bucket_name: str, item: dict[str, Any]) -> str:
    value = _observable_value(item)
    lowered = value.lower()
    host = _normalized_observable_host(bucket_name, value)
    haystack = _value_noise_haystack(item)
    if bool(item.get("operational_correlation")):
        return ""
    if host in PRESERVED_PUBLIC_TEST_HOSTS:
        return ""
    if host in PLACEHOLDER_DOMAINS:
        return "placeholder_value"
    if bucket_name == "domains" and _is_platform_namespace_value(value):
        return "platform_namespace"
    if host in DOCUMENTATION_REFERENCE_HOSTS or any(marker in lowered for marker in DOCUMENTATION_VALUE_MARKERS):
        return "documentation_reference"
    if bucket_name == "domains" and any(marker in haystack for marker in OAUTH_SCOPE_MARKERS):
        return "documentation_reference"
    if bucket_name == "domains" and host in {
        "firebase-settings.crashlytics.com",
        "firebaseinstallations.googleapis.com",
        "firebaseremoteconfig.googleapis.com",
        "firebaseremoteconfigrealtime.googleapis.com",
        "www.googleapis.com",
    }:
        return "sdk_reference"
    if host in DEMO_MEDIA_HOSTS or any(marker in lowered or marker in haystack for marker in DEMO_MEDIA_VALUE_MARKERS):
        return "demo_media_reference"
    if bucket_name == "endpoints":
        return _endpoint_value_noise_reason(value, item)
    return ""


def _observable_host_cleaning_reason(bucket_name: str, host: str, item: dict[str, Any], policy: dict[str, Any]) -> str:
    normalized_host = str(host or "").strip().lower().rstrip(".")
    if not normalized_host:
        return ""
    if bool(item.get("operational_correlation")) and (
        normalized_host in PRESERVED_OPERATIONAL_PUBLIC_HOSTS
        or normalized_host.endswith(PRESERVED_OPERATIONAL_PUBLIC_SUFFIXES)
    ):
        return ""
    if normalized_host in set(policy.get("ignore_exact_domains") or set()):
        return "configured_exact_domain"
    for pattern in list(policy.get("compiled_ignore_domain_patterns") or []):
        if pattern.search(normalized_host):
            return "configured_domain_pattern"
    if bool(item.get("operational_correlation")):
        return ""
    builtin_reason = _observable_builtin_cleaning_reason(bucket_name, item)
    if builtin_reason:
        return builtin_reason
    return ""


def _observable_value_cleaning_reason(bucket_name: str, item: dict[str, Any], policy: dict[str, Any]) -> str:
    value = _observable_value(item)
    if value:
        for pattern in list(policy.get("compiled_ignore_value_patterns") or []):
            if pattern.search(value):
                return "configured_value_pattern"
    if bool(item.get("operational_correlation")):
        return ""
    builtin_reason = _observable_builtin_cleaning_reason(bucket_name, item)
    if builtin_reason:
        return builtin_reason
    return ""


def _persist_observable_cleaned_inputs(report: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    artifacts = report.setdefault("artifacts", {})
    raw_paths = artifacts.get("observable_raw_paths") or {}
    if not isinstance(raw_paths, dict):
        raw_paths = {}
    policy = _observable_cleaning_policy(config)
    cleaned_paths: dict[str, str] = {}
    summary: dict[str, Any] = {
        "enabled": bool(policy.get("enabled", True)),
        "apply_to_buckets": sorted(str(item) for item in set(policy.get("apply_to_buckets") or set())),
        "buckets": {},
    }

    for bucket_name in CLEANED_INPUT_BUCKETS:
        raw_path = str(raw_paths.get(bucket_name) or "").strip()
        if not raw_path:
            continue
        raw_items = _load_jsonl(raw_path)
        cleaned_items: list[dict[str, Any]] = []
        filtered_count = 0
        source_filtered_count = 0
        value_filtered_count = 0
        source_filter_reasons: dict[str, int] = {}
        value_filter_reasons: dict[str, int] = {}
        cleaning_applied = bool(policy.get("enabled", True)) and bucket_name in set(policy.get("apply_to_buckets") or set())
        for item in raw_items:
            source_filter_reason = _observable_source_filter_reason(bucket_name, item, report, config)
            if source_filter_reason:
                filtered_count += 1
                source_filtered_count += 1
                source_filter_reasons[source_filter_reason] = source_filter_reasons.get(source_filter_reason, 0) + 1
                continue
            value_filter_reason = _observable_value_cleaning_reason(bucket_name, item, policy) if cleaning_applied else ""
            if value_filter_reason:
                filtered_count += 1
                value_filtered_count += 1
                value_filter_reasons[value_filter_reason] = value_filter_reasons.get(value_filter_reason, 0) + 1
                continue
            host = _observable_candidate_host(bucket_name, item)
            host_filter_reason = (
                _observable_host_cleaning_reason(bucket_name, host, item, policy)
                if cleaning_applied and host
                else ""
            )
            if host_filter_reason:
                filtered_count += 1
                value_filtered_count += 1
                value_filter_reasons[host_filter_reason] = value_filter_reasons.get(host_filter_reason, 0) + 1
                continue
            cleaned_items.append(item)

        cleaned_path = _cleaned_observable_bucket_path(raw_path, bucket_name)
        cleaned_path.parent.mkdir(parents=True, exist_ok=True)
        with cleaned_path.open("w", encoding="utf-8") as handle:
            for item in cleaned_items:
                if isinstance(item, dict):
                    handle.write(json.dumps(item, ensure_ascii=True) + "\n")
        cleaned_paths[bucket_name] = str(cleaned_path)
        summary["buckets"][bucket_name] = {
            "raw_count": len(raw_items),
            "cleaned_count": len(cleaned_items),
            "filtered_count": filtered_count,
            "source_filtered_count": source_filtered_count,
            "value_filtered_count": value_filtered_count,
            "source_filter_reasons": dict(sorted(source_filter_reasons.items())),
            "value_filter_reasons": dict(sorted(value_filter_reasons.items())),
            "cleaning_applied": cleaning_applied,
            "raw_path": raw_path,
            "cleaned_path": str(cleaned_path),
        }

    artifacts["observable_cleaned_paths"] = cleaned_paths
    report["observable_cleaning_summary"] = summary
    return summary


def _load_raw_observable_bucket(report: dict[str, Any], bucket_name: str) -> tuple[str, list[dict[str, Any]]]:
    cleaned_paths = ((report.get("artifacts") or {}).get("observable_cleaned_paths") or {})
    raw_paths = ((report.get("artifacts") or {}).get("observable_raw_paths") or {})
    if not isinstance(cleaned_paths, dict):
        cleaned_paths = {}
    if not isinstance(raw_paths, dict):
        raw_paths = {}

    items: list[dict[str, Any]] = []
    preferred_path = ""
    if bucket_name in CLEANED_INPUT_BUCKETS:
        preferred_path = str(cleaned_paths.get(bucket_name) or "").strip()
        if not preferred_path and bucket_name == "endpoints":
            preferred_path = str(cleaned_paths.get("api_endpoints") or "").strip()
    if preferred_path and Path(preferred_path).exists():
        return preferred_path, _load_jsonl(preferred_path)

    raw_path = str(raw_paths.get(bucket_name) or "").strip()
    if not raw_path and bucket_name == "endpoints":
        raw_path = str(raw_paths.get("api_endpoints") or "").strip()
    if raw_path:
        items.extend(_load_jsonl(raw_path))
    if bucket_name == "domains" and not preferred_path:
        legacy_subdomains_path = str(raw_paths.get("subdomains") or "").strip()
        if legacy_subdomains_path:
            legacy_items = _load_jsonl(legacy_subdomains_path)
            for item in legacy_items:
                item = dict(item)
                item.setdefault("domain_kind", "subdomain")
                item.setdefault("root_domain", ".".join(str(item.get("normalized_value") or "").split(".")[-2:]))
                items.append(item)

    if items:
        return raw_path, items

    inventory = report.get("observable_inventory", {}) or {}
    fallback_items = list(inventory.get(bucket_name) or [])
    if bucket_name == "endpoints":
        fallback_items.extend(item for item in list(inventory.get("api_endpoints") or []) if isinstance(item, dict))
    if bucket_name == "domains":
        for item in list(inventory.get("subdomains") or []):
            if isinstance(item, dict):
                copied = dict(item)
                copied.setdefault("domain_kind", "subdomain")
                copied.setdefault("root_domain", ".".join(str(copied.get("normalized_value") or "").split(".")[-2:]))
                fallback_items.append(copied)
    return raw_path, [dict(item) for item in fallback_items if isinstance(item, dict)]


def _filter_source_noise_observables(
    bucket_name: str,
    observables: list[dict[str, Any]],
    report: dict[str, Any],
    config: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    filtered_items: list[dict[str, Any]] = []
    reason_counts: dict[str, int] = {}
    for observable in observables:
        if not isinstance(observable, dict):
            continue
        reason = _observable_source_filter_reason(bucket_name, observable, report, config)
        if reason:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
            continue
        filtered_items.append(observable)
    return filtered_items, {
        "input_count": len([item for item in observables if isinstance(item, dict)]),
        "filtered_count": sum(reason_counts.values()),
        "output_count": len(filtered_items),
        "reasons": dict(sorted(reason_counts.items())),
    }


def _normalize_snippet(item: dict[str, Any], line: int) -> dict[str, Any] | None:
    snippet = item.get("snippet")
    if isinstance(snippet, dict) and str(snippet.get("text") or "").strip():
        return {
            "text": str(snippet.get("text") or ""),
            "start_line": int(snippet.get("start_line") or line),
            "focus_line": int(snippet.get("focus_line") or line),
        }
    evidence_snippet = str(item.get("evidence_snippet") or "").strip()
    if not evidence_snippet:
        return None
    return {
        "text": evidence_snippet,
        "start_line": line,
        "focus_line": line,
    }


def _normalize_location(item: dict[str, Any]) -> dict[str, Any]:
    location = item.get("location") if isinstance(item.get("location"), dict) else {}
    path = str(location.get("path") or item.get("source_path") or "")
    line = int(location.get("line") or 1)
    surface = str(item.get("surface") or item.get("source_layer") or "")
    normalized = {
        "path": path,
        "line": line,
        "surface": surface,
    }
    snippet = _normalize_snippet(item, line)
    if snippet:
        normalized["snippet"] = snippet
    return normalized


def _normalize_location_dict(location: dict[str, Any]) -> dict[str, Any]:
    path = str(location.get("path") or "")
    line = int(location.get("line") or 1)
    surface = str(location.get("surface") or "")
    normalized = {
        "path": path,
        "line": line,
        "surface": surface,
    }
    snippet = location.get("snippet")
    if isinstance(snippet, dict) and str(snippet.get("text") or "").strip():
        normalized["snippet"] = {
            "text": str(snippet.get("text") or ""),
            "start_line": int(snippet.get("start_line") or line),
            "focus_line": int(snippet.get("focus_line") or line),
        }
    return normalized


def _extract_primary_location(item: dict[str, Any]) -> dict[str, Any] | None:
    primary_location = item.get("primary_location")
    if isinstance(primary_location, dict) and str(primary_location.get("path") or "").strip():
        return _normalize_location_dict(primary_location)
    locations = item.get("locations")
    if isinstance(locations, list):
        for location in locations:
            if isinstance(location, dict) and str(location.get("path") or "").strip():
                return _normalize_location_dict(location)
    location = _normalize_location(item)
    return location if str(location.get("path") or "").strip() else None


def _extract_additional_locations_count(item: dict[str, Any]) -> int:
    explicit_count = item.get("additional_locations_count")
    if explicit_count is not None:
        return max(0, int(explicit_count or 0))
    locations = item.get("locations")
    if isinstance(locations, list):
        return max(0, len([location for location in locations if isinstance(location, dict)]) - 1)
    return 0


def _candidate_sort_key(item: dict[str, Any]) -> tuple[int, int, str]:
    confidence = str(item.get("confidence") or "medium")
    return (
        -int(item.get("occurrence_count") or 0),
        {"high": 0, "medium": 1, "low": 2}.get(confidence, 3),
        str(item.get("normalized_value") or ""),
    )


def _merge_bucket_candidates(bucket_name: str, observables: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    seen_locations: dict[tuple[str, str], set[tuple[str, int]]] = {}
    for observable in observables:
        kind = str(observable.get("kind") or bucket_name.rstrip("s") or "observable").strip()
        normalized_value = str(
            observable.get("normalized_value")
            or observable.get("raw_value")
            or observable.get("value")
            or ""
        ).strip()
        if not normalized_value:
            continue
        key = (kind, normalized_value)
        raw_value = str(observable.get("raw_value") or observable.get("value") or normalized_value)
        location = _normalize_location(observable)
        if key not in merged:
            merged[key] = {
                "kind": kind,
                "value": raw_value,
                "normalized_value": normalized_value,
                "occurrence_count": 0,
                "tool_detectors": [],
                "primary_location": None,
                "additional_locations_count": 0,
                "raw_path": "",
                "confidence": str(observable.get("confidence") or "medium"),
            }
            seen_locations[key] = set()
            for extra_key in ("classification", "secret_kind", "sensitivity", "domain_kind", "root_domain", *OPERATIONAL_CONTEXT_EXTRA_KEYS):
                if observable.get(extra_key) is not None:
                    merged[key][extra_key] = observable.get(extra_key)
            for extra_key in (
                "protocol_hint",
                "endpoint_shape",
                "context_status",
                "context_warning",
                "nearby_hosts",
                "nearby_base_urls",
                "http_methods",
                "http_headers",
                "body_hints",
                "query_hints",
                "mqtt_operations",
                "mqtt_topics",
                "mqtt_broker_hints",
                "websocket_hints",
                "payload_keys",
                "snippets",
                "file_classification",
                "source_file_size",
            ):
                if observable.get(extra_key) is not None:
                    merged[key][extra_key] = observable.get(extra_key)
        candidate = merged[key]
        for extra_key in OPERATIONAL_CONTEXT_EXTRA_KEYS:
            value = observable.get(extra_key)
            if value not in (None, "", [], {}) and candidate.get(extra_key) in (None, "", [], {}):
                candidate[extra_key] = value
        candidate["occurrence_count"] = int(candidate.get("occurrence_count") or 0) + 1
        detector = str(observable.get("tool_or_detector") or "unknown")
        detectors = candidate.setdefault("tool_detectors", [])
        if detector not in detectors:
            detectors.append(detector)
        location_key = (str(location.get("path") or ""), int(location.get("line") or 1))
        if str(location.get("path") or "").strip() and location_key not in seen_locations[key]:
            seen_locations[key].add(location_key)
            if not isinstance(candidate.get("primary_location"), dict):
                candidate["primary_location"] = location
            else:
                candidate["additional_locations_count"] = int(candidate.get("additional_locations_count") or 0) + 1
        if not candidate.get("raw_path") and observable.get("raw_path"):
            candidate["raw_path"] = str(observable.get("raw_path") or "")
    candidates = list(merged.values())
    candidates.sort(key=_candidate_sort_key)
    return candidates


def _compact_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    compact = {
        "kind": str(candidate.get("kind") or ""),
        "value": str(candidate.get("value") or candidate.get("normalized_value") or ""),
        "normalized_value": str(candidate.get("normalized_value") or candidate.get("value") or ""),
        "occurrence_count": int(candidate.get("occurrence_count") or 0),
        "tool_detectors": list(candidate.get("tool_detectors") or []),
        "additional_locations_count": int(candidate.get("additional_locations_count") or 0),
        "raw_path": str(candidate.get("raw_path") or ""),
    }
    primary_location = _extract_primary_location(candidate)
    if primary_location:
        compact["primary_location"] = primary_location
    for extra_key in (
        "classification",
        "secret_kind",
        "sensitivity",
        "domain_kind",
        "root_domain",
        *OPERATIONAL_CONTEXT_EXTRA_KEYS,
        "protocol_hint",
        "endpoint_shape",
        "context_status",
        "context_warning",
        "nearby_hosts",
        "nearby_base_urls",
        "http_methods",
        "http_headers",
        "body_hints",
        "query_hints",
        "mqtt_operations",
        "mqtt_topics",
        "mqtt_broker_hints",
        "websocket_hints",
        "payload_keys",
        "snippets",
        "file_classification",
        "source_file_size",
    ):
        if candidate.get(extra_key) is not None:
            compact[extra_key] = candidate.get(extra_key)
    return compact


def _persisted_dir(report: dict[str, Any]) -> Path | None:
    persisted_dir = str(((report.get("artifacts") or {}).get("persisted_dir")) or "").strip()
    return Path(persisted_dir) if persisted_dir else None


def _relative_to_persisted(report: dict[str, Any], path: str | None) -> str:
    target = str(path or "").strip()
    if not target:
        return ""
    persisted_dir = _persisted_dir(report)
    if not persisted_dir:
        return target
    try:
        return str(Path(target).resolve().relative_to(persisted_dir.resolve()))
    except Exception:
        return Path(target).name if Path(target).name else target


def _truncate_text(text: str, *, limit: int) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[: limit - 3].rstrip() + "..."


def _compact_candidate_for_ai(report: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    compact = {
        "kind": str(candidate.get("kind") or ""),
        "value": str(candidate.get("value") or candidate.get("normalized_value") or ""),
        "normalized_value": str(candidate.get("normalized_value") or candidate.get("value") or ""),
        "occurrence_count": int(candidate.get("occurrence_count") or 0),
        "tool_detectors": list(candidate.get("tool_detectors") or [])[:3],
        "additional_locations_count": int(candidate.get("additional_locations_count") or 0),
        "raw_path": _relative_to_persisted(report, str(candidate.get("raw_path") or "")),
    }
    primary_location = _extract_primary_location(candidate)
    if primary_location:
        line = int(primary_location.get("line") or 1)
        compact_location = {
            "relative_path": _relative_to_persisted(report, str(primary_location.get("path") or "")),
            "line": line,
            "surface": str(primary_location.get("surface") or ""),
        }
        snippet = primary_location.get("snippet")
        if isinstance(snippet, dict) and str(snippet.get("text") or "").strip():
            compact_location["snippet"] = {
                "text": _truncate_text(str(snippet.get("text") or ""), limit=180),
                "start_line": int(snippet.get("start_line") or line),
                "focus_line": int(snippet.get("focus_line") or line),
            }
        compact["primary_location"] = compact_location
    for extra_key in (
        "classification",
        "secret_kind",
        "sensitivity",
        "domain_kind",
        "root_domain",
        *OPERATIONAL_CONTEXT_EXTRA_KEYS,
        "protocol_hint",
        "endpoint_shape",
        "context_status",
        "context_warning",
        "nearby_hosts",
        "nearby_base_urls",
        "http_methods",
        "http_headers",
        "body_hints",
        "query_hints",
        "mqtt_operations",
        "mqtt_topics",
        "mqtt_broker_hints",
        "websocket_hints",
        "payload_keys",
        "file_classification",
        "source_file_size",
    ):
        if candidate.get(extra_key) is not None:
            compact[extra_key] = candidate.get(extra_key)
    return compact


def _endpoint_reconstruction_policy(config: dict[str, Any]) -> dict[str, Any]:
    default_policy = dict(
        ((DEFAULT_PLATFORM_CONFIG.get("intelligence") or {}).get("endpoint_reconstruction") or {})
    )
    override_policy = dict((((config.get("intelligence") or {}).get("endpoint_reconstruction")) or {}))
    merged = {**default_policy, **override_policy}
    protocols = {
        str(item).strip().lower()
        for item in list(merged.get("protocols") or ["http", "websocket", "mqtt"])
        if str(item).strip()
    }
    return {
        "enabled": bool(merged.get("enabled", True)),
        "protocols": protocols,
        "max_source_bytes": int(merged.get("max_source_bytes") or 262144),
        "max_snippet_lines": int(merged.get("max_snippet_lines") or 120),
        "max_variants_per_endpoint": int(merged.get("max_variants_per_endpoint") or 3),
        "infer_host_from_nearby_context": bool(merged.get("infer_host_from_nearby_context", True)),
    }


def _endpoint_protocol_from_candidate(candidate: dict[str, Any]) -> str:
    explicit = str(candidate.get("protocol_hint") or "").strip().lower()
    if explicit:
        return explicit
    value = str(candidate.get("normalized_value") or candidate.get("value") or "").strip().lower()
    parsed = urlparse(value if "://" in value else "")
    scheme = str(parsed.scheme or "").lower()
    if scheme in {"http", "https"}:
        return "http"
    if scheme in {"ws", "wss"}:
        return "websocket"
    if scheme in {"mqtt", "mqtts", "ssl"}:
        return "mqtt"
    if scheme == "tcp":
        return "tcp"
    if "/" in value and "://" not in value and not value.startswith("$"):
        return "http"
    return "unknown"


def _extract_unique_matches(text: str, pattern: re.Pattern[str], *, limit: int = 12) -> list[str]:
    values: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(text):
        if match.groups():
            value = next((str(group).strip() for group in match.groups() if str(group or "").strip()), "")
        else:
            value = str(match.group(0) or "").strip()
        if not value:
            continue
        if value in seen:
            continue
        seen.add(value)
        values.append(value)
        if len(values) >= limit:
            break
    return values


def _split_lines_window(path: str, line: int, *, max_source_bytes: int, max_snippet_lines: int) -> tuple[str, int, int]:
    target = Path(str(path or ""))
    try:
        source_file_size = target.stat().st_size
    except OSError:
        return "", 0, 0
    if source_file_size > max_source_bytes:
        return "", source_file_size, 0
    try:
        text = target.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "", source_file_size, 0
    lines = text.splitlines()
    if not lines:
        return "", source_file_size, 0
    focus = max(1, int(line or 1))
    half_window = max(10, max_snippet_lines // 2)
    start = max(0, focus - half_window - 1)
    end = min(len(lines), focus + half_window)
    return "\n".join(lines[start:end]), source_file_size, start + 1


def _header_candidates(text: str) -> list[str]:
    headers: list[str] = []
    seen: set[str] = set()
    for name in HTTP_HEADER_NAMES:
        pattern = re.compile(rf"\b{re.escape(name)}\s*:\s*([^\r\n]+)", re.IGNORECASE)
        for value in _extract_unique_matches(text, pattern, limit=2):
            candidate = f"{name}: {value}"
            if candidate.lower() in seen:
                continue
            seen.add(candidate.lower())
            headers.append(candidate)
    websocket_pattern = re.compile(rf"\b{WEBSOCKET_HEADER_PREFIX}[A-Za-z-]+\s*:\s*([^\r\n]+)", re.IGNORECASE)
    for value in _extract_unique_matches(text, websocket_pattern, limit=4):
        headers.append(value if value.lower().startswith("sec-websocket-") else f"{WEBSOCKET_HEADER_PREFIX}*: {value}")
    return headers[:12]


def _endpoint_context_payload(report: dict[str, Any], candidate: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    primary_location = _extract_primary_location(candidate) or {}
    source_path = str(primary_location.get("path") or "")
    source_line = int(primary_location.get("line") or 1)
    endpoint_value = str(candidate.get("value") or candidate.get("normalized_value") or "")
    protocol_hint = _endpoint_protocol_from_candidate(candidate)
    context: dict[str, Any] = {
        "endpoint_value": endpoint_value,
        "normalized_value": str(candidate.get("normalized_value") or endpoint_value),
        "protocol_hint": protocol_hint,
        "source_path": source_path,
        "source_line": source_line,
        "source_file_size": 0,
        "context_status": "not_classified",
        "context_warning": "",
        "nearby_hosts": [],
        "nearby_base_urls": [],
        "http_methods": [],
        "http_headers": [],
        "body_hints": [],
        "query_hints": [],
        "mqtt_operations": [],
        "mqtt_topics": [],
        "mqtt_broker_hints": [],
        "websocket_hints": [],
        "payload_keys": [],
        "config_keys": list(candidate.get("config_keys") or []),
        "auth_material_refs": list(candidate.get("auth_material_refs") or []),
        "usage_evidence": list(candidate.get("usage_evidence") or []),
        "request_method_hints": list(candidate.get("request_method_hints") or []),
        "header_hints": list(candidate.get("header_hints") or []),
        "environment_hint": str(candidate.get("environment_hint") or ""),
        "config_group_id": str(candidate.get("config_group_id") or ""),
        "config_context": candidate.get("config_context") if isinstance(candidate.get("config_context"), dict) else {},
        "operational_correlation": bool(candidate.get("operational_correlation")),
        "snippets": [],
    }
    if not source_path:
        context["context_warning"] = "No hay archivo fuente legible para reconstrucción contextual."
        return context
    window_text, file_size, start_line = _split_lines_window(
        source_path,
        source_line,
        max_source_bytes=int(policy.get("max_source_bytes") or 262144),
        max_snippet_lines=int(policy.get("max_snippet_lines") or 120),
    )
    context["source_file_size"] = file_size
    if file_size > int(policy.get("max_source_bytes") or 262144):
        context["context_status"] = "heavy_source_skipped"
        context["context_warning"] = "No se reconstruyó la petición porque el archivo fuente fue demasiado pesado para análisis contextual."
        return context
    if not window_text.strip():
        context["context_warning"] = "No se pudo leer contenido útil del archivo fuente para contexto."
        return context

    absolute_urls = _extract_unique_matches(window_text, re.compile(r"(?:https?|wss?|mqtts?|ssl|tcp)://[^\s'\"<>`]+"), limit=10)
    nearby_hosts = [urlparse(url).hostname or "" for url in absolute_urls]
    nearby_hosts.extend(_extract_unique_matches(window_text, HOST_HEADER_PATTERN, limit=4))
    nearby_hosts = [str(item).strip() for item in nearby_hosts if str(item).strip()]
    context["nearby_hosts"] = list(dict.fromkeys(nearby_hosts))[:8]
    context["nearby_base_urls"] = list(dict.fromkeys(absolute_urls + _extract_unique_matches(window_text, BASE_URL_PATTERN, limit=4)))[:8]
    context["http_methods"] = list(dict.fromkeys(value.upper() for value in _extract_unique_matches(window_text, HTTP_REQUEST_LINE_PATTERN, limit=10)))[:10]
    context["http_headers"] = _header_candidates(window_text)
    context["request_method_hints"] = list(dict.fromkeys(list(context.get("request_method_hints") or []) + list(context["http_methods"])))[:10]
    context["header_hints"] = list(dict.fromkeys(list(context.get("header_hints") or []) + list(context["http_headers"])))[:12]
    context["query_hints"] = list(dict.fromkeys(_extract_unique_matches(window_text, QUERY_KEY_PATTERN, limit=10)))[:10]
    context["payload_keys"] = list(dict.fromkeys(_extract_unique_matches(window_text, JSON_KEY_PATTERN, limit=12)))[:12]
    context["config_keys"] = list(dict.fromkeys(list(context.get("config_keys") or []) + list(context["payload_keys"])))[:24]
    context["body_hints"] = [
        hint
        for hint in (
            "application/json" if "application/json" in window_text.lower() else "",
            "multipart/form-data" if "multipart/form-data" in window_text.lower() else "",
            "application/x-www-form-urlencoded" if "application/x-www-form-urlencoded" in window_text.lower() else "",
            "token" if "token" in window_text.lower() else "",
            "payload" if "payload" in window_text.lower() else "",
            "data" if "data" in window_text.lower() else "",
        )
        if hint
    ][:8]
    mqtt_operations: list[str] = []
    lowered = window_text.lower()
    for token in ("publish", "subscribe", "unsubscribe"):
        if token in lowered:
            mqtt_operations.append(token)
    context["mqtt_operations"] = mqtt_operations
    context["mqtt_topics"] = [
        topic
        for topic in _extract_unique_matches(window_text, MQTT_TOPIC_PATTERN, limit=12)
        if "/" in topic and not topic.lower().startswith(("http://", "https://", "ws://", "wss://"))
    ][:10]
    mqtt_broker_hints = [
        value
        for value in absolute_urls
        if urlparse(value).scheme.lower() in {"mqtt", "mqtts", "ssl", "tcp"}
    ]
    for marker in ("mq_url", "mq_port", "clientid", "username", "password"):
        if marker in lowered:
            mqtt_broker_hints.append(marker)
    context["mqtt_broker_hints"] = list(dict.fromkeys(mqtt_broker_hints))[:8]
    websocket_hints: list[str] = []
    for marker in ("Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "ws://", "wss://"):
        if marker.lower() in lowered:
            websocket_hints.append(marker)
    context["websocket_hints"] = websocket_hints[:8]

    snippet_lines = window_text.splitlines()
    for index, snippet_line in enumerate(snippet_lines, start=start_line):
        lowered_line = snippet_line.lower()
        if endpoint_value.lower() in lowered_line or any(
            marker in lowered_line
            for marker in ("http/", "host:", "content-type", "authorization", "upgrade: websocket", "mqtt", "topic", "mq_url", "mq_port")
        ):
            context["snippets"].append({"line": index, "text": _truncate_text(snippet_line, limit=220)})
        if len(context["snippets"]) >= 8:
            break

    if context["websocket_hints"]:
        context["file_classification"] = "websocket_like"
    elif context["mqtt_operations"] or context["mqtt_topics"] or context["mqtt_broker_hints"]:
        context["file_classification"] = "mqtt_like"
    elif context["http_methods"] or context["http_headers"] or context["nearby_base_urls"]:
        context["file_classification"] = "http_like"
    else:
        context["file_classification"] = "unclassified"

    context["context_status"] = "analyzed" if context["file_classification"] != "unclassified" else "not_classified"
    if context["context_status"] != "analyzed":
        context["context_warning"] = "No hubo suficiente señal contextual para reconstruir una petición confiable."
    return context


def _persist_endpoint_contexts(report: dict[str, Any], contexts: list[dict[str, Any]]) -> str:
    persisted_dir = _persisted_dir(report)
    if not persisted_dir:
        return ""
    path = persisted_dir / "script-results" / "observables" / "raw" / "endpoints_context.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for item in contexts:
            if isinstance(item, dict):
                handle.write(json.dumps(item, ensure_ascii=True) + "\n")
    artifacts = report.setdefault("artifacts", {})
    artifacts["endpoint_context_path"] = str(path)
    return str(path)


def _enrich_endpoint_candidates(
    *,
    report: dict[str, Any],
    candidates: list[dict[str, Any]],
    config: dict[str, Any],
) -> list[dict[str, Any]]:
    policy = _endpoint_reconstruction_policy(config)
    contexts: list[dict[str, Any]] = []
    enriched: list[dict[str, Any]] = []
    for candidate in candidates:
        context = _endpoint_context_payload(report, candidate, policy)
        enriched_candidate = dict(candidate)
        for key in (
            "protocol_hint",
            "context_status",
            "context_warning",
            "nearby_hosts",
            "nearby_base_urls",
            "http_methods",
            "http_headers",
            "body_hints",
            "query_hints",
            "mqtt_operations",
            "mqtt_topics",
            "mqtt_broker_hints",
            "websocket_hints",
            "payload_keys",
            "config_keys",
            "auth_material_refs",
            "usage_evidence",
            "request_method_hints",
            "header_hints",
            "environment_hint",
            "config_group_id",
            "config_context",
            "operational_correlation",
            "snippets",
            "file_classification",
            "source_file_size",
        ):
            if context.get(key) not in (None, ""):
                enriched_candidate[key] = context.get(key)
        contexts.append(context)
        enriched.append(enriched_candidate)
    _persist_endpoint_contexts(report, contexts)
    return enriched


def build_intelligence_category_payload(
    *,
    category: str,
    report: dict[str, Any],
    analysis: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    shared = _build_shared_payload(report, analysis)
    raw_path, raw_observables = _load_raw_observable_bucket(report, category)
    raw_observables, source_filter_summary = _filter_source_noise_observables(
        category,
        raw_observables,
        report,
        config,
    )
    for observable in raw_observables:
        if not isinstance(observable, dict):
            continue
        observable.setdefault("raw_path", raw_path)
    candidates = [_compact_candidate(candidate) for candidate in _merge_bucket_candidates(category, raw_observables)]
    if category == "endpoints":
        candidates = _enrich_endpoint_candidates(report=report, candidates=candidates, config=config)
    return {
        "bucket": category,
        **shared,
        "raw_path": raw_path,
        "observable_count": len(candidates),
        "observables": candidates,
        "source_filter_summary": source_filter_summary,
    }


def _candidate_text_parts(candidate: dict[str, Any]) -> tuple[str, str, str, str]:
    value = str(candidate.get("normalized_value") or candidate.get("value") or "").strip()
    lower_value = value.lower()
    primary_location = _extract_primary_location(candidate) or {}
    path = str(primary_location.get("path") or "").strip()
    snippet = ""
    raw_snippet = primary_location.get("snippet")
    if isinstance(raw_snippet, dict):
        snippet = str(raw_snippet.get("text") or "")
    return lower_value, snippet.lower(), path.lower(), str(primary_location.get("surface") or "").lower()


def _candidate_host(candidate: dict[str, Any]) -> str:
    value = str(candidate.get("normalized_value") or candidate.get("value") or "").strip().lower()
    if not value:
        return ""
    parsed = urlparse(value if "://" in value else f"https://{value}")
    return str(parsed.hostname or "").lower()


def _is_noise_host(host: str) -> bool:
    if not host:
        return False
    if host in NOISE_HOSTS:
        return True
    return any(host.endswith(suffix) for suffix in NOISE_HOST_SUFFIXES)


def _looks_like_package_namespace(candidate: dict[str, Any]) -> bool:
    value, snippet, path, surface = _candidate_text_parts(candidate)
    if not value:
        return False
    if any(value.startswith(prefix) for prefix in PACKAGE_NAMESPACE_PREFIXES):
        return True
    if snippet.startswith(f"package {value}") or snippet.startswith(f"import {value}"):
        return True
    if "package " in snippet and value in snippet:
        return True
    if "import " in snippet and value in snippet:
        return True
    if "xmlns" in snippet and value in snippet:
        return True
    if any(marker in path for marker in CODE_NAMESPACE_PATH_HINTS) and value.startswith(("android.", "androidx.", "com.", "org.", "io.", "kotlin.", "java.", "javax.")):
        return True
    if surface in {"smali", "java_text", "text_tree"} and value.startswith(("android.", "androidx.", "com.", "org.", "io.", "kotlin.", "java.", "javax.")):
        return True
    return False


def _looks_like_false_domain_token(candidate: dict[str, Any]) -> bool:
    value, snippet, _, _ = _candidate_text_parts(candidate)
    if not value:
        return False
    if value.startswith("config.") and len(value.split(".")) == 2:
        return True
    if value in {"ascii.us", "charencoding.us", "charsets.us"}:
        return True
    if "us_ascii" in snippet or "charset" in snippet:
        return True
    if 'split="' in snippet and "config." in snippet:
        return True
    if value.endswith(".info") and ("package " in snippet or "logger" in snippet):
        return True
    return False


def _has_operational_signal(candidate: dict[str, Any], *, bucket: str) -> bool:
    if bool(candidate.get("operational_correlation")):
        return True
    value, snippet, _, _ = _candidate_text_parts(candidate)
    haystack = f"{value}\n{snippet}"
    if any(token in haystack for token in NETWORK_ACTION_HINTS):
        return True
    if any(marker in haystack for marker in ("base_url", "endpoint", "host=", "server=", "broker", "oauth", "login", "mqtt", "token=", "registry", "topic", "mq_url", "mq_port")):
        return True
    if bucket in {"urls", "endpoints"}:
        if re.search(r"/v\d+(?:/|$)", value):
            return True
        if any(marker in value for marker in ("/api/", "/oauth2/", "/oauth/", "/token", "/login", "/auth/", "/update", "/device", "/forward", "/revoke")):
            return True
    if bucket == "endpoints":
        if any(marker in value for marker in ("/downloads", "/registries", "/devices", "/orders", "/users", "beegol/agents/", "beegol/agents/status/")):
            return True
        if str(candidate.get("protocol_hint") or "") in {"mqtt", "websocket"}:
            return True
    if bucket == "domains" and any(marker in value for marker in ("accounts.", "login.", "oauth.", "api.", "mqtt.", "broker.", "registry.")):
        return True
    return False


def _is_placeholder_url(value: str) -> bool:
    lowered = value.lower()
    return "%s" in lowered or "%1$s" in lowered or "%2$s" in lowered or "%d" in lowered


def _is_docs_or_reference_url(candidate: dict[str, Any]) -> bool:
    value, snippet, _, _ = _candidate_text_parts(candidate)
    host = _candidate_host(candidate)
    if _is_noise_host(host):
        return True
    if any(marker in value for marker in DOC_URL_MARKERS):
        return True
    if "copyright" in snippet or "all rights reserved" in snippet:
        return True
    if "semantic versioning" in snippet:
        return True
    if host == "github.com" and any(marker in value for marker in ("/blob/", "/issues/", "/wiki/")):
        return True
    return False


def _is_devtool_url(candidate: dict[str, Any]) -> bool:
    value, snippet, _, _ = _candidate_text_parts(candidate)
    return any(marker in value for marker in DEVTOOL_URL_MARKERS) or "debugger" in snippet or "packager" in snippet


def _is_oauth_scope_url(candidate: dict[str, Any]) -> bool:
    value, snippet, _, _ = _candidate_text_parts(candidate)
    return any(marker in value for marker in OAUTH_SCOPE_MARKERS) or "static final" in snippet and "/auth/" in value


def _domain_prefilter_decision(candidate: dict[str, Any]) -> dict[str, str]:
    value, _, _, _ = _candidate_text_parts(candidate)
    if bool(candidate.get("operational_correlation")):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Correlacionar con los endpoints y secretos del mismo grupo de configuración.",
            "reason": "El dominio aparece correlacionado con endpoints, autenticación o material TLS en una configuración estructurada.",
        }
    if _looks_like_package_namespace(candidate) or _looks_like_false_domain_token(candidate):
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No priorizar; el valor parece namespace o token interno de código.",
            "reason": "El valor coincide con namespace de código, package name o token estructural no operativo.",
        }
    if _is_noise_host(_candidate_host(candidate)):
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No priorizar salvo correlación funcional adicional.",
            "reason": "El dominio corresponde a documentación, librería o infraestructura conocida no operativa.",
        }
    if value.endswith(".apps.googleusercontent.com"):
        return {
            "action": "keep_deterministic",
            "verdict": "context_dependent",
            "relevance": "medium",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Tratarlo como identificador OAuth o client ID, no como backend directo.",
            "reason": "El valor corresponde a un dominio asociado a client IDs OAuth y no requiere juicio adicional para clasificarlo.",
        }
    if _has_operational_signal(candidate, bucket="domains"):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Correlacionar con backend, autenticación y tráfico esperado.",
            "reason": "El dominio tiene señal operativa suficiente en nombre, snippet o contexto de configuración.",
        }
    return {
        "action": "needs_ai_review",
        "verdict": "inconclusive",
        "relevance": "medium",
        "sensitivity": "unknown",
        "false_positive_risk": "medium",
        "follow_up": "Validar semánticamente si es first-party, third-party o ruido residual.",
        "reason": "El dominio no es ruido obvio, pero tampoco tiene suficiente señal determinista para priorizarlo.",
    }


def _url_prefilter_decision(bucket: str, candidate: dict[str, Any]) -> dict[str, str]:
    value, snippet, _, _ = _candidate_text_parts(candidate)
    parsed = urlparse(value)
    host = str(parsed.hostname or "").lower()
    if bool(candidate.get("operational_correlation")):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Correlacionar con secretos, certificados y lógica de consumo del mismo grupo de configuración.",
            "reason": "La URL aparece correlacionada con material de autenticación o configuración operativa estructurada.",
        }
    if _is_docs_or_reference_url(candidate) or _is_devtool_url(candidate):
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No priorizar; la URL corresponde a documentación, licencias o tooling de desarrollo.",
            "reason": "La URL coincide con documentación, referencias de librería o tooling/debug conocido.",
        }
    if bucket == "endpoints" and _is_oauth_scope_url(candidate):
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No tratar como endpoint operativo; corresponde a scope o identificador de autorización.",
            "reason": "La cadena parece scope OAuth o identificador de permisos, no endpoint de backend.",
        }
    if _is_placeholder_url(value) and (_is_devtool_url(candidate) or not _has_operational_signal(candidate, bucket=bucket)):
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No priorizar; es una plantilla genérica o endpoint de desarrollo.",
            "reason": "La URL usa placeholders y no muestra señal suficiente de backend real.",
        }
    if bucket == "endpoints" and host and _has_operational_signal(candidate, bucket=bucket):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Revisar autenticación, autorización y exposición de este endpoint.",
            "reason": "El endpoint tiene ruta y contexto con señal operativa suficiente para aceptarlo sin IA.",
        }
    if bucket == "urls" and host and _has_operational_signal(candidate, bucket=bucket):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Correlacionar con flujos de red y backend asociado.",
            "reason": "La URL tiene señal operativa suficiente en host, path o snippet.",
        }
    if bucket == "urls" and host and host in {"accounts.google.com", "login.live.com", "login.yahoo.com"}:
        return {
            "action": "keep_deterministic",
            "verdict": "context_dependent",
            "relevance": "medium",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Validar si la aplicación usa este proveedor de identidad en flujos reales.",
            "reason": "La URL pertenece a un proveedor de identidad conocido y es útil como contexto operativo.",
        }
    if bucket == "endpoints" and not host and "://" not in value and _has_operational_signal(candidate, bucket=bucket):
        return {
            "action": "needs_ai_review",
            "verdict": "inconclusive",
            "relevance": "medium",
            "sensitivity": "unknown",
            "false_positive_risk": "medium",
            "follow_up": "Revisar si la plantilla o ruta relativa apunta a backend real.",
            "reason": "El endpoint parece operativo, pero aún es ambiguo por su forma parcial o templated.",
        }
    return {
        "action": "needs_ai_review",
        "verdict": "inconclusive",
        "relevance": "medium",
        "sensitivity": "unknown",
        "false_positive_risk": "medium",
        "follow_up": "Validar semánticamente si la URL corresponde a superficie real o a referencia residual.",
        "reason": "La URL no es ruido obvio, pero tampoco tiene suficiente señal determinista para aceptarse.",
    }


def _endpoint_prefilter_decision(candidate: dict[str, Any]) -> dict[str, str]:
    context_status = str(candidate.get("context_status") or "not_classified")
    protocol_hint = str(candidate.get("protocol_hint") or _endpoint_protocol_from_candidate(candidate))
    endpoint_shape = str(candidate.get("endpoint_shape") or "")
    value, _, _, _ = _candidate_text_parts(candidate)
    if bool(candidate.get("operational_correlation")):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Reconstruir request y validar controles usando el grupo de configuración correlacionado.",
            "reason": "El endpoint está correlacionado con autenticación, certificados o secretos dentro de una configuración estructurada.",
        }
    if _is_docs_or_reference_url(candidate) or _is_devtool_url(candidate):
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No priorizar; corresponde a referencia de librería, documentación o tooling.",
            "reason": "El endpoint parece una referencia genérica y no una superficie operativa real.",
        }
    if context_status == "heavy_source_skipped":
        return {
            "action": "keep_deterministic",
            "verdict": "context_dependent",
            "relevance": "medium",
            "sensitivity": "unknown",
            "false_positive_risk": "medium",
            "follow_up": "Revisar manualmente el raw porque el archivo fuente fue demasiado pesado para reconstrucción contextual.",
            "reason": "Se conservó el endpoint, pero no se envió a IA por el tamaño del archivo fuente.",
        }
    if protocol_hint == "mqtt" and (_has_operational_signal(candidate, bucket="endpoints") or endpoint_shape == "topic"):
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Correlacionar broker, topic y operación publish/subscribe.",
            "reason": "El endpoint tiene señal MQTT suficiente para tratarse como superficie operativa.",
        }
    if context_status == "analyzed" and _has_operational_signal(candidate, bucket="endpoints") and protocol_hint in {"http", "websocket"}:
        return {
            "action": "keep_deterministic",
            "verdict": "likely_real",
            "relevance": "high",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "Revisar autenticación, cabeceras y exposición del flujo reconstruido.",
            "reason": "El endpoint tiene contexto de request suficiente para aceptarse sin juicio adicional.",
        }
    if endpoint_shape in {"relative_path", "topic"} and _has_operational_signal(candidate, bucket="endpoints"):
        return {
            "action": "needs_ai_review",
            "verdict": "inconclusive",
            "relevance": "medium",
            "sensitivity": "unknown",
            "false_positive_risk": "medium",
            "follow_up": "Reconstruir host, método u operación usando el contexto cercano del archivo.",
            "reason": "El endpoint parece operativo, pero aún necesita completar host, método o broker.",
        }
    if "://%s" in value or "%s:" in value:
        return {
            "action": "needs_ai_review",
            "verdict": "inconclusive",
            "relevance": "medium",
            "sensitivity": "unknown",
            "false_positive_risk": "medium",
            "follow_up": "Inferir host y request desde contexto local o placeholders explícitos.",
            "reason": "El endpoint usa plantillas y requiere reconstrucción controlada.",
        }
    return {
        "action": "needs_ai_review",
        "verdict": "inconclusive",
        "relevance": "medium",
        "sensitivity": "unknown",
        "false_positive_risk": "medium",
        "follow_up": "Validar semánticamente si representa una superficie cliente-servicio real.",
        "reason": "El endpoint no es ruido obvio, pero tampoco tiene suficiente contexto determinista.",
    }


def _ip_prefilter_decision(candidate: dict[str, Any]) -> dict[str, str]:
    classification = str(candidate.get("classification") or "unknown")
    if classification in {"private", "loopback", "link_local", "cgnat"}:
        return {
            "action": "keep_deterministic",
            "verdict": "context_dependent",
            "relevance": "medium",
            "sensitivity": "internal",
            "false_positive_risk": "low",
            "follow_up": "Determinar si corresponde a infraestructura interna real o a ejemplos embebidos.",
            "reason": "La IP es interna o local y puede conservar valor operativo sin requerir IA.",
        }
    if classification in {"reserved", "multicast"}:
        return {
            "action": "drop_known_noise",
            "verdict": "likely_noise",
            "relevance": "low",
            "sensitivity": "public",
            "false_positive_risk": "low",
            "follow_up": "No priorizar salvo correlación directa con lógica de red observada.",
            "reason": "La IP está en un rango reservado o multicast y no aporta valor operativo por defecto.",
        }
    return {
        "action": "needs_ai_review",
        "verdict": "inconclusive",
        "relevance": "medium",
        "sensitivity": "public" if classification == "public" else "unknown",
        "false_positive_risk": "medium",
        "follow_up": "Validar si la IP pública o ambigua corresponde a infraestructura real.",
        "reason": "La IP requiere revisión semántica adicional por su posible relevancia externa.",
    }


def _secret_prefilter_decision(_: dict[str, Any]) -> dict[str, str]:
    return {
        "action": "needs_ai_review",
        "verdict": "inconclusive",
        "relevance": "high",
        "sensitivity": "unknown",
        "false_positive_risk": "medium",
        "follow_up": "Mantener revisión semántica completa por el alto valor potencial del material.",
        "reason": "Los secretos se envían completos a IA porque el volumen es bajo y el valor analítico es alto.",
    }


def _prefilter_decision(bucket: str, candidate: dict[str, Any]) -> dict[str, str]:
    if bucket == "domains":
        return _domain_prefilter_decision(candidate)
    if bucket == "endpoints":
        return _endpoint_prefilter_decision(candidate)
    if bucket == "urls":
        return _url_prefilter_decision(bucket, candidate)
    if bucket == "ips":
        return _ip_prefilter_decision(candidate)
    return _secret_prefilter_decision(candidate)


def _build_review_entry(
    bucket: str,
    observable: dict[str, Any],
    verdict: str,
    relevance: str,
    sensitivity: str,
    fp_risk: str,
    follow_up: str,
    *,
    reasoning_summary: str,
) -> dict[str, Any]:
    entry = {
        "kind": str(observable.get("kind") or ""),
        "value": str(observable.get("value") or observable.get("normalized_value") or ""),
        "normalized_value": str(observable.get("normalized_value") or observable.get("value") or ""),
        "verdict": verdict,
        "reasoning_summary": reasoning_summary,
        "operational_relevance": relevance,
        "sensitivity": sensitivity,
        "false_positive_risk": fp_risk,
        "recommended_follow_up": follow_up,
        "occurrence_count": int(observable.get("occurrence_count") or 0),
        "tool_detectors": list(observable.get("tool_detectors") or []),
        "additional_locations_count": _extract_additional_locations_count(observable),
        "raw_path": str(observable.get("raw_path") or ""),
        "bucket": bucket,
    }
    primary_location = _extract_primary_location(observable)
    if primary_location:
        entry["primary_location"] = primary_location
    if observable.get("context_status") is not None:
        entry["context_status"] = str(observable.get("context_status") or "not_classified")
    if observable.get("context_warning") is not None:
        entry["context_warning"] = str(observable.get("context_warning") or "")
    if observable.get("request_variants") is not None:
        entry["request_variants"] = list(observable.get("request_variants") or [])
    for extra_key in OPERATIONAL_CONTEXT_EXTRA_KEYS:
        if observable.get(extra_key) is not None:
            entry[extra_key] = observable.get(extra_key)
    return entry


def _placeholder_request_variant(observable: dict[str, Any]) -> list[dict[str, Any]]:
    protocol = _endpoint_protocol_from_candidate(observable)
    value = str(observable.get("normalized_value") or observable.get("value") or "")
    nearby_hosts = list(observable.get("nearby_hosts") or [])
    http_headers = list(observable.get("http_headers") or [])
    request_variants: list[dict[str, Any]] = []
    if protocol in {"http", "websocket"}:
        parsed = urlparse(value if "://" in value else "")
        scheme = parsed.scheme or ("wss" if protocol == "websocket" else "https")
        host = parsed.hostname or (str(nearby_hosts[0]) if nearby_hosts else "$HOSTNAME")
        port = parsed.port or ""
        path = parsed.path or (value if value.startswith("/") else "/")
        method = "GET" if protocol == "websocket" else "$METHOD"
        header_map: dict[str, str] = {}
        for header in http_headers[:8]:
            if ":" not in str(header):
                continue
            name, header_value = str(header).split(":", 1)
            header_map[name.strip()] = header_value.strip()
        if protocol == "websocket":
            header_map.setdefault("Upgrade", "websocket")
            header_map.setdefault("Connection", "Upgrade")
        header_lines = [f"{name}: {header_value}" for name, header_value in header_map.items()]
        request_text = "\n".join(
            [
                f"{method} {path} HTTP/1.1",
                f"Host: {host}{f':{port}' if port else ''}",
                *header_lines,
                "",
                "$BODY" if protocol == "http" else "",
            ]
        ).strip()
        request_variants.append(
            {
                "protocol": protocol,
                "confidence": "low",
                "completeness": "partial",
                "request_text": request_text,
                "structured": {
                    "method": method,
                    "scheme": scheme,
                    "host": host,
                    "port": str(port),
                    "path": path,
                    "headers": header_map,
                    "body": "$BODY" if protocol == "http" else "",
                    **({"upgrade": True} if protocol == "websocket" else {}),
                },
                "evidence_refs": [str(observable.get("raw_path") or "")],
            }
        )
    elif protocol == "mqtt":
        broker_hints = list(observable.get("mqtt_broker_hints") or [])
        topic = value if "/" in value and "://" not in value else (str((observable.get("mqtt_topics") or ["$TOPIC"])[0]))
        request_variants.append(
            {
                "protocol": "mqtt",
                "confidence": "low",
                "completeness": "partial",
                "request_text": "\n".join(
                    [
                        f"TRANSPORT mqtts://{str(broker_hints[0]) if broker_hints else '$BROKER_HOST:$BROKER_PORT'}",
                        f"OPERATION {str((observable.get('mqtt_operations') or ['publish'])[0]).upper()}",
                        f"TOPIC {topic or '$TOPIC'}",
                        "PAYLOAD $PAYLOAD",
                    ]
                ),
                "structured": {
                    "transport": "mqtts",
                    "broker_host": "$BROKER_HOST",
                    "broker_port": "$BROKER_PORT",
                    "operation": str((observable.get("mqtt_operations") or ["publish"])[0]).lower(),
                    "topic": topic or "$TOPIC",
                    "payload": "$PAYLOAD",
                },
                "evidence_refs": [str(observable.get("raw_path") or "")],
            }
        )
    return request_variants


def _build_prefilter_entry(bucket: str, candidate: dict[str, Any], decision: dict[str, str]) -> dict[str, Any]:
    entry = _build_review_entry(
        bucket,
        candidate,
        str(decision.get("verdict") or "inconclusive"),
        str(decision.get("relevance") or "low"),
        str(decision.get("sensitivity") or "unknown"),
        str(decision.get("false_positive_risk") or "medium"),
        str(decision.get("follow_up") or "Revisar manualmente el contexto del observable."),
        reasoning_summary=str(decision.get("reason") or "Sin motivo adicional."),
    )
    entry["prefilter_action"] = str(decision.get("action") or "needs_ai_review")
    if bucket == "endpoints" and not entry.get("request_variants") and entry["prefilter_action"] != "drop_known_noise":
        entry["request_variants"] = _placeholder_request_variant(candidate)
    return entry


def _prefilter_bucket(
    *,
    bucket: str,
    report: dict[str, Any],
    payload: dict[str, Any],
    profile: str,
) -> dict[str, Any]:
    candidates = list(payload.get("observables") or [])
    review_items: list[dict[str, Any]] = []
    skipped_items: list[dict[str, Any]] = []
    accepted: list[dict[str, Any]] = []
    needs_ai_candidates: list[dict[str, Any]] = []
    needs_ai_review_items: list[dict[str, Any]] = []
    for candidate in candidates:
        decision = _prefilter_decision(bucket, candidate)
        entry = _build_prefilter_entry(bucket, candidate, decision)
        action = str(decision.get("action") or "needs_ai_review")
        if action == "drop_known_noise":
            skipped_items.append(entry)
        elif action == "keep_deterministic":
            accepted.append(entry)
            review_items.append(entry)
        else:
            needs_ai_candidates.append(candidate)
            review_items.append(entry)
            needs_ai_review_items.append(entry)
    metrics = {
        "profile": profile,
        "raw_count": len(candidates),
        "skipped_known_noise_count": len(skipped_items),
        "accepted_deterministically_count": len(accepted),
        "sent_to_ai_count": len(needs_ai_candidates),
        "selected_by_ai_count": 0,
        "discarded_by_ai_count": 0,
        "payload_bytes_total": 0,
        "chunk_count": 0,
    }
    return {
        "bucket": bucket,
        "raw_path": str(payload.get("raw_path") or ""),
        "review": review_items,
        "skipped": skipped_items,
        "accepted": accepted,
        "needs_ai_candidates": needs_ai_candidates,
        "needs_ai_review_items": needs_ai_review_items,
        "metrics": metrics,
    }


def _domain_verdict(observable: dict[str, Any]) -> tuple[str, str, str, str, str]:
    value = str(observable.get("normalized_value") or observable.get("value") or "").strip().lower()
    if not value:
        return "inconclusive", "low", "unknown", "medium", "Revisar contexto adicional de uso."
    if bool(observable.get("operational_correlation")):
        return "likely_real", "high", "public", "low", "Correlacionar con endpoints y secretos del mismo grupo de configuración."
    if value in NOISE_HOSTS or any(marker in value for marker in ("schemas.android.com", "w3.org", "googlesource")):
        return "likely_noise", "low", "public", "low", "Infraestructura de librería o documentación; no priorizar sin correlación adicional."
    if any(token in value for token in NETWORK_ACTION_HINTS):
        return "likely_real", "high", "public", "low", "Correlacionar con backend, autenticación y superficie expuesta."
    if str(observable.get("domain_kind") or "") == "subdomain":
        return "context_dependent", "medium", "public", "medium", "Parece subdominio operativo; validar relación first-party y contexto funcional."
    return "inconclusive", "low", "unknown", "medium", "No hay suficiente contexto para priorizarlo como dominio operativo."


def _url_verdict(bucket: str, observable: dict[str, Any]) -> tuple[str, str, str, str, str]:
    value = str(observable.get("normalized_value") or observable.get("value") or "").strip()
    lowered = value.lower()
    parsed = urlparse(value)
    host = str(parsed.hostname or "").lower()
    if bool(observable.get("operational_correlation")):
        return "likely_real", "high", "public", "low", "Correlacionado con autenticación o configuración operativa estructurada."
    if host in NOISE_HOSTS or any(marker in lowered for marker in ("schemas.android.com", "w3.org", "googlesource")):
        return "likely_noise", "low", "public", "low", "Referencia de librería, documentación o configuración no operativa."
    if bucket == "endpoints":
        return "likely_real", "high", "public", "low", "Revisar autenticación, autorización y exposición del endpoint."
    if any(token in lowered for token in NETWORK_ACTION_HINTS):
        return "likely_real", "high", "public", "low", "Parece URL operativa; revisar controles y superficie alcanzable."
    return "context_dependent", "medium", "public", "medium", "La URL requiere correlación con el flujo de la aplicación o el firmware."


def _ip_verdict(observable: dict[str, Any]) -> tuple[str, str, str, str, str]:
    classification = str(observable.get("classification") or "unknown")
    if classification == "public":
        return "likely_real", "high", "public", "low", "Validar pertenencia, servicio asociado y exposición real."
    if classification in {"private", "loopback", "link_local", "cgnat"}:
        return "context_dependent", "medium", "internal", "low", "Determinar si corresponde a infraestructura interna real o ejemplo técnico."
    if classification in {"reserved", "multicast"}:
        return "likely_noise", "low", "public", "low", "No priorizar salvo correlación directa con comportamiento observado."
    return "inconclusive", "low", "unknown", "medium", "No hay suficiente contexto para decidir su relevancia operativa."


def _secret_verdict(observable: dict[str, Any]) -> tuple[str, str, str, str, str]:
    kind = str(observable.get("kind") or "")
    secret_kind = str(observable.get("secret_kind") or kind)
    sensitivity = str(observable.get("sensitivity") or "unknown")
    if kind in {"keystore", "private_key"} or secret_kind in {"keystore", "private_key_material", "pem_private_key"}:
        return "validated_semantically", "high", "high", "low", "Revisión manual prioritaria de alcance, passphrase y posible reutilización."
    if kind == "certificate" and sensitivity == "public":
        return "public_or_non_secret", "low", "public", "low", "Material público de confianza; no tratar como secreto."
    if kind == "oauth_client_id" or secret_kind == "google_cloud_platform_oauth":
        return "public_or_non_secret", "medium", "public", "low", "Puede ser relevante para contexto, pero no es secreto por sí solo."
    if kind in {"api_key", "token", "jwt", "password"}:
        return "likely_real", "high", "high", "medium", "Validar restricciones, alcance y contexto de uso antes de priorizar impacto."
    if kind == "password_hash_candidate":
        return "context_dependent", "medium", "medium", "high", "Confirmar si es password hash real o checksum no sensible."
    return "inconclusive", "low", "unknown", "medium", "Requiere más contexto sobre la ruta fuente y su uso."


def _bucket_summary(bucket: str) -> str:
    return {
        "domains": "Se priorizaron dominios con señal operativa y se descartó infraestructura de librería o documentación.",
        "urls": "Se separaron URLs operativas de referencias genéricas o de librería.",
        "endpoints": "Se priorizaron superficies operativas cliente-servicio y se reconstruyeron requests cuando hubo contexto suficiente.",
        "ips": "Se clasificaron IPs según su tipo y posible relevancia operativa.",
        "secrets": "Se separó material autenticador sensible de certificados públicos e identificadores no secretos.",
    }[bucket]


def _fallback_verdict(bucket: str, observable: dict[str, Any]) -> tuple[str, str, str, str, str]:
    if bucket == "domains":
        return _domain_verdict(observable)
    if bucket in {"urls", "endpoints"}:
        return _url_verdict(bucket, observable)
    if bucket == "ips":
        return _ip_verdict(observable)
    return _secret_verdict(observable)


def _build_fallback_review(bucket: str, payload: dict[str, Any]) -> dict[str, Any]:
    observables = list(payload.get("observables") or [])
    selected: list[dict[str, Any]] = []
    discarded: list[dict[str, Any]] = []
    for observable in observables:
        verdict, relevance, sensitivity, fp_risk, follow_up = _fallback_verdict(bucket, observable)
        entry = _build_review_entry(
            bucket,
            observable,
            verdict,
            relevance,
            sensitivity,
            fp_risk,
            follow_up,
            reasoning_summary=(
                f"Clasificación offline basada en `{observable.get('kind', '')}` y en la evidencia consolidada de sus ubicaciones."
            ),
        )
        if bucket == "endpoints" and not entry.get("request_variants"):
            entry["request_variants"] = _placeholder_request_variant(observable)
        if verdict in {"likely_noise", "public_or_non_secret"}:
            discarded.append(entry)
        else:
            selected.append(entry)
    return {
        "bucket": bucket,
        "raw_path": str(payload.get("raw_path") or ""),
        "reviewed_count": len(observables),
        "selected_count": len(selected),
        "discarded_count": len(discarded),
        "selected": selected,
        "discarded": discarded,
        "summary": _bucket_summary(bucket),
        "limitations": list(payload.get("limitations") or [])[:3],
        "source": "deterministic",
    }


def _review_item_key(item: dict[str, Any]) -> tuple[str, str]:
    return (
        str(item.get("kind") or ""),
        str(item.get("normalized_value") or item.get("value") or ""),
    )


def _normalize_review_entry(bucket: str, candidate_index: dict[tuple[str, str], dict[str, Any]], item: dict[str, Any]) -> dict[str, Any]:
    lookup_key = (
        str(item.get("kind") or ""),
        str(item.get("normalized_value") or item.get("value") or ""),
    )
    candidate = dict(candidate_index.get(lookup_key) or {})
    if not candidate and item.get("value"):
        for key, value in candidate_index.items():
            if str(value.get("value") or "") == str(item.get("value") or ""):
                candidate = dict(value)
                lookup_key = key
                break
    base = _build_review_entry(
        bucket,
        candidate or {
            "kind": item.get("kind"),
            "value": item.get("value"),
            "normalized_value": item.get("normalized_value") or item.get("value"),
            "occurrence_count": item.get("occurrence_count") or 0,
            "tool_detectors": item.get("tool_detectors") or [],
            "raw_path": item.get("raw_path") or "",
        },
        str(item.get("verdict") or "inconclusive"),
        str(item.get("operational_relevance") or "low"),
        str(item.get("sensitivity") or "unknown"),
        str(item.get("false_positive_risk") or "medium"),
        str(item.get("recommended_follow_up") or "Revisar manualmente el contexto del observable."),
        reasoning_summary=str(item.get("reasoning_summary") or "Sin explicación adicional."),
    )
    if item.get("tool_detectors"):
        base["tool_detectors"] = list(item.get("tool_detectors") or [])
    if item.get("occurrence_count") is not None:
        base["occurrence_count"] = int(item.get("occurrence_count") or 0)
    if item.get("raw_path"):
        base["raw_path"] = str(item.get("raw_path") or "")
    for extra_key in OPERATIONAL_CONTEXT_EXTRA_KEYS:
        if item.get(extra_key) is not None:
            base[extra_key] = item.get(extra_key)
    base["additional_locations_count"] = _extract_additional_locations_count(candidate)
    context_status = item.get("context_status", candidate.get("context_status"))
    if context_status is not None:
        base["context_status"] = str(context_status or "not_classified")
    context_warning = item.get("context_warning", candidate.get("context_warning"))
    if context_warning is not None:
        base["context_warning"] = str(context_warning or "")
    request_variants = item.get("request_variants")
    if isinstance(request_variants, list):
        base["request_variants"] = list(request_variants)
    elif bucket == "endpoints":
        base["request_variants"] = _placeholder_request_variant(candidate or base)
    return base


def _normalize_codex_review(bucket: str, payload: dict[str, Any], parsed: dict[str, Any]) -> dict[str, Any]:
    candidate_index = {
        _review_item_key(candidate): candidate for candidate in list(payload.get("observables") or [])
    }
    selected = [
        _normalize_review_entry(bucket, candidate_index, item)
        for item in list(parsed.get("selected") or [])
        if isinstance(item, dict)
    ]
    discarded = [
        _normalize_review_entry(bucket, candidate_index, item)
        for item in list(parsed.get("discarded") or [])
        if isinstance(item, dict)
    ]
    return {
        "bucket": bucket,
        "raw_path": str(parsed.get("raw_path") or payload.get("raw_path") or ""),
        "reviewed_count": int(parsed.get("reviewed_count") or len(payload.get("observables") or [])),
        "selected_count": int(parsed.get("selected_count") or len(selected)),
        "discarded_count": int(parsed.get("discarded_count") or len(discarded)),
        "selected": selected,
        "discarded": discarded,
        "summary": str(parsed.get("summary") or _bucket_summary(bucket)),
        "limitations": [str(item) for item in list(parsed.get("limitations") or [])[:6]],
        "source": "codex",
    }


def _merge_review_lists(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        key = _review_item_key(item)
        if key not in merged:
            merged[key] = dict(item)
            continue
        existing = merged[key]
        existing["occurrence_count"] = max(
            int(existing.get("occurrence_count") or 0),
            int(item.get("occurrence_count") or 0),
        )
        existing_detectors = existing.setdefault("tool_detectors", [])
        for detector in list(item.get("tool_detectors") or []):
            if detector not in existing_detectors:
                existing_detectors.append(detector)
        if not existing.get("primary_location"):
            primary_location = _extract_primary_location(item)
            if primary_location:
                existing["primary_location"] = primary_location
        if not existing.get("context_status") and item.get("context_status"):
            existing["context_status"] = item.get("context_status")
        if not existing.get("context_warning") and item.get("context_warning"):
            existing["context_warning"] = item.get("context_warning")
        if not existing.get("request_variants") and item.get("request_variants"):
            existing["request_variants"] = list(item.get("request_variants") or [])
        for extra_key in OPERATIONAL_CONTEXT_EXTRA_KEYS:
            if existing.get(extra_key) in (None, "", [], {}) and item.get(extra_key) not in (None, "", [], {}):
                existing[extra_key] = item.get(extra_key)
        existing["additional_locations_count"] = max(
            int(existing.get("additional_locations_count") or 0),
            int(item.get("additional_locations_count") or 0),
        )
    merged_items = list(merged.values())
    merged_items.sort(key=_candidate_sort_key)
    return merged_items


def _consolidate_chunk_reviews(bucket: str, raw_path: str, reviews: list[dict[str, Any]]) -> dict[str, Any]:
    selected = _merge_review_lists([item for review in reviews for item in list(review.get("selected") or [])])
    discarded = _merge_review_lists([item for review in reviews for item in list(review.get("discarded") or [])])
    limitations: list[str] = []
    for review in reviews:
        for item in list(review.get("limitations") or []):
            text = str(item).strip()
            if text and text not in limitations:
                limitations.append(text)
    sources = {str(review.get("source") or "unknown") for review in reviews}
    return {
        "bucket": bucket,
        "raw_path": raw_path,
        "reviewed_count": sum(int(review.get("reviewed_count") or 0) for review in reviews),
        "selected_count": len(selected),
        "discarded_count": len(discarded),
        "selected": selected,
        "discarded": discarded,
        "summary": " ".join(str(review.get("summary") or "").strip() for review in reviews if str(review.get("summary") or "").strip()),
        "limitations": limitations[:8],
        "source": "codex" if sources == {"codex"} else ("deterministic" if sources == {"deterministic"} else "mixed"),
    }


def _compose_bucket_summary(bucket: str, metrics: dict[str, Any], ai_summary: str) -> str:
    parts = [
        (
            f"Prefiltro balanceado: {int(metrics.get('skipped_known_noise_count') or 0)} omitidos por ruido conocido, "
            f"{int(metrics.get('accepted_deterministically_count') or 0)} aceptados sin IA y "
            f"{int(metrics.get('sent_to_ai_count') or 0)} enviados a IA."
        )
    ]
    if ai_summary.strip():
        parts.append(ai_summary.strip())
    elif int(metrics.get("accepted_deterministically_count") or 0) > 0:
        parts.append(_bucket_summary(bucket))
    return " ".join(part for part in parts if part).strip()


def _merge_prefilter_and_ai_reviews(
    *,
    bucket: str,
    raw_path: str,
    prefilter: dict[str, Any],
    ai_review: dict[str, Any] | None,
) -> dict[str, Any]:
    metrics = dict(prefilter.get("metrics") or {})
    deterministic_selected = list(prefilter.get("accepted") or [])
    deterministic_discarded = list(prefilter.get("skipped") or [])
    ai_selected = list((ai_review or {}).get("selected") or [])
    ai_discarded = list((ai_review or {}).get("discarded") or [])
    metrics["selected_by_ai_count"] = len(ai_selected)
    metrics["discarded_by_ai_count"] = len(ai_discarded)
    selected = _merge_review_lists(deterministic_selected + ai_selected)
    discarded = _merge_review_lists(deterministic_discarded + ai_discarded)
    limitations: list[str] = []
    for item in list((ai_review or {}).get("limitations") or []):
        text = str(item).strip()
        if text and text not in limitations:
            limitations.append(text)
    source = "deterministic"
    if ai_review and int(metrics.get("sent_to_ai_count") or 0) > 0:
        source = "mixed" if deterministic_selected or deterministic_discarded else str(ai_review.get("source") or "codex")
    return {
        "bucket": bucket,
        "raw_path": raw_path,
        "reviewed_count": int(metrics.get("raw_count") or 0),
        "selected_count": len(selected),
        "discarded_count": len(discarded),
        "selected": selected,
        "discarded": discarded,
        "summary": _compose_bucket_summary(bucket, metrics, str((ai_review or {}).get("summary") or "")),
        "limitations": limitations[:8],
        "source": source,
    }


def _payload_size_bytes(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def _chunk_observables(
    payload: dict[str, Any],
    *,
    max_items: int,
    max_payload_bytes: int,
) -> list[list[dict[str, Any]]]:
    observables = list(payload.get("observables") or [])
    if not observables:
        return []
    item_limit = max(1, int(max_items or 24))
    payload_limit = max(1024, int(max_payload_bytes or 65536))
    base_payload = {
        **payload,
        "observables": [],
        "observable_count": 0,
    }
    chunks: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for observable in observables:
        candidate_chunk = current + [observable]
        candidate_payload = {
            **base_payload,
            "observables": candidate_chunk,
            "observable_count": len(candidate_chunk),
        }
        if current and (len(candidate_chunk) > item_limit or _payload_size_bytes(candidate_payload) > payload_limit):
            chunks.append(current)
            current = [observable]
            continue
        current = candidate_chunk
    if current:
        chunks.append(current)
    return chunks


def _build_bucket_ai_payload(
    *,
    bucket: str,
    report: dict[str, Any],
    analysis: dict[str, Any],
    payload: dict[str, Any],
    observables: list[dict[str, Any]],
    prefilter_metrics: dict[str, Any],
    chunk_index: int,
    chunk_total: int,
) -> dict[str, Any]:
    shared = _build_shared_payload(report, analysis)
    return {
        "bucket": bucket,
        "artifact": shared["artifact"],
        "identity": shared["identity"],
        "raw_path": _relative_to_persisted(report, str(payload.get("raw_path") or "")),
        "prefilter_metrics": {
            "raw_count": int(prefilter_metrics.get("raw_count") or 0),
            "skipped_known_noise_count": int(prefilter_metrics.get("skipped_known_noise_count") or 0),
            "accepted_deterministically_count": int(prefilter_metrics.get("accepted_deterministically_count") or 0),
            "sent_to_ai_count": int(prefilter_metrics.get("sent_to_ai_count") or 0),
        },
        "chunk_index": chunk_index,
        "chunk_total": chunk_total,
        "observable_count": len(observables),
        "observable_total_count": int(prefilter_metrics.get("sent_to_ai_count") or len(observables)),
        "observables": [_compact_candidate_for_ai(report, item) for item in observables],
    }


def _build_summary_payload(
    *,
    report: dict[str, Any],
    analysis: dict[str, Any],
    reviews: dict[str, dict[str, Any]],
    prefilter_summary: dict[str, Any],
    ai_budget_metrics: dict[str, Any],
) -> dict[str, Any]:
    shared = _build_shared_payload(report, analysis)
    compact_reviews: dict[str, Any] = {}
    for bucket, review in reviews.items():
        compact_reviews[bucket] = {
            "bucket": bucket,
            "reviewed_count": int(review.get("reviewed_count") or 0),
            "selected_count": int(review.get("selected_count") or 0),
            "discarded_count": int(review.get("discarded_count") or 0),
            "summary": str(review.get("summary") or ""),
            "top_selected": [
                {
                    "kind": item.get("kind"),
                    "value": item.get("value"),
                    "verdict": item.get("verdict"),
                    "reasoning_summary": item.get("reasoning_summary"),
                }
                for item in list(review.get("selected") or [])[:4]
            ],
            "top_discarded": [
                {
                    "kind": item.get("kind"),
                    "value": item.get("value"),
                    "verdict": item.get("verdict"),
                    "reasoning_summary": item.get("reasoning_summary"),
                }
                for item in list(review.get("discarded") or [])[:3]
            ],
        }
    return {
        "artifact": shared["artifact"],
        "identity": shared["identity"],
        "observable_summary": _observable_summary_counts(report),
        "prefilter_summary": prefilter_summary,
        "ai_budget_metrics": ai_budget_metrics,
        "reviews": compact_reviews,
    }


def _build_summary_fallback(reviews: dict[str, dict[str, Any]]) -> dict[str, Any]:
    top_validated: list[dict[str, Any]] = []
    top_noise: list[dict[str, Any]] = []
    limitations: list[str] = []
    bucket_reviews: list[dict[str, Any]] = []
    for bucket, review in reviews.items():
        bucket_reviews.append(
            {
                "bucket": bucket,
                "reviewed_count": int(review.get("reviewed_count") or 0),
                "selected_count": int(review.get("selected_count") or 0),
                "discarded_count": int(review.get("discarded_count") or 0),
                "summary": str(review.get("summary") or ""),
            }
        )
        for item in list(review.get("selected") or [])[:4]:
            top_validated.append(
                {
                    "bucket": bucket,
                    "kind": item.get("kind"),
                    "value": item.get("value"),
                    "verdict": item.get("verdict"),
                    "reasoning_summary": item.get("reasoning_summary"),
                }
            )
        for item in list(review.get("discarded") or [])[:3]:
            top_noise.append(
                {
                    "bucket": bucket,
                    "kind": item.get("kind"),
                    "value": item.get("value"),
                    "verdict": item.get("verdict"),
                    "reasoning_summary": item.get("reasoning_summary"),
                }
            )
        limitations.extend(str(item) for item in (review.get("limitations") or []))
    return {
        "summary_text": (
            f"Se revisaron semánticamente {sum(int(review.get('reviewed_count') or 0) for review in reviews.values())} "
            "observables consolidados. Se priorizó señal operativa en dominios, URLs, endpoints, IPs y secretos, "
            "separando ruido, material público e ítems inconclusos."
        ),
        "bucket_reviews": bucket_reviews,
        "top_validated": top_validated[:10],
        "top_noise": top_noise[:8],
        "limitations": list(dict.fromkeys(limitations))[:6],
        "source": "deterministic",
    }


def run_intelligence_pipeline(
    *,
    artifact_type: str,
    artifact_path: Path,
    report: dict[str, Any],
    analysis: dict[str, Any],
    analysis_context: str | None,
    emit_event: EventSink | None,
    config: dict[str, Any],
) -> dict[str, Any]:
    policy = dict((config.get("intelligence") or {}))
    observable_cleaning_summary = _persist_observable_cleaned_inputs(report, config)
    if not bool(policy.get("enabled", True)):
        disabled_summary = {
            "summary_text": "La capa de inteligencia especializada está deshabilitada en la configuración.",
            "bucket_reviews": [],
            "top_validated": [],
            "top_noise": [],
            "limitations": [],
            "source": "disabled",
        }
        return {
            "reviews": {},
            "summary": disabled_summary,
            "prefilter_summary": {"profile": str(policy.get("prefilter_profile") or "balanced"), "buckets": {}},
            "ai_budget_metrics": {"profile": str(policy.get("prefilter_profile") or "balanced"), "buckets": {}, "payload_bytes_total": 0},
            "prefilter_artifacts": {},
            "observable_cleaning_summary": observable_cleaning_summary,
        }

    max_per_chunk = int(policy.get("max_observables_per_category") or 24)
    max_payload_bytes = int(policy.get("max_payload_bytes_per_agent") or 65536)
    profile = str(policy.get("prefilter_profile") or "balanced")
    reviews: dict[str, dict[str, Any]] = {}
    prefilter_summary: dict[str, Any] = {"profile": profile, "buckets": {}}
    ai_budget_metrics: dict[str, Any] = {"profile": profile, "buckets": {}, "payload_bytes_total": 0}
    prefilter_artifacts: dict[str, Any] = {}
    bucket_states: dict[str, dict[str, Any]] = {}

    for bucket in INTELLIGENCE_BUCKETS:
        payload = build_intelligence_category_payload(
            category=bucket,
            report=report,
            analysis=analysis,
            config=config,
        )
        total_observables = int(payload.get("observable_count") or 0)
        if str(policy.get("execution_policy") or "conditional") == "conditional" and total_observables <= 0:
            continue

        prefilter = _prefilter_bucket(
            bucket=bucket,
            report=report,
            payload=payload,
            profile=profile,
        )
        metrics = dict(prefilter.get("metrics") or {})
        raw_path = str(payload.get("raw_path") or "")
        prefilter_artifacts[bucket] = {
            "raw_path": raw_path,
            "review": list(prefilter.get("review") or []),
            "skipped": list(prefilter.get("skipped") or []),
        }

        if emit_event:
            emit_event(
                "job.phase_changed",
                f"observable_prefilter_{bucket}",
                f"Prefiltro {bucket}",
                (
                    f"Se clasifican {total_observables} observables de {bucket}: "
                    f"{int(metrics.get('skipped_known_noise_count') or 0)} omitidos, "
                    f"{int(metrics.get('accepted_deterministically_count') or 0)} aceptados sin IA y "
                    f"{int(metrics.get('sent_to_ai_count') or 0)} enviados a IA."
                ),
                None,
                "info",
                {
                    "bucket": bucket,
                    **metrics,
                },
            )

        bucket_states[bucket] = {
            "payload": payload,
            "prefilter": prefilter,
            "metrics": metrics,
            "raw_path": raw_path,
        }

    for bucket in INTELLIGENCE_BUCKETS:
        state = bucket_states.get(bucket)
        if not state:
            continue
        payload = dict(state.get("payload") or {})
        prefilter = dict(state.get("prefilter") or {})
        metrics = dict(state.get("metrics") or {})
        raw_path = str(state.get("raw_path") or payload.get("raw_path") or "")
        ai_candidates = list(prefilter.get("needs_ai_candidates") or [])
        chunk_reviews: list[dict[str, Any]] = []
        if ai_candidates:
            compact_ai_candidates = [_compact_candidate_for_ai(report, item) for item in ai_candidates]
            seed_payload = _build_bucket_ai_payload(
                bucket=bucket,
                report=report,
                analysis=analysis,
                payload=payload,
                observables=[],
                prefilter_metrics=metrics,
                chunk_index=1,
                chunk_total=1,
            )
            chunks = _chunk_observables(
                {
                    **seed_payload,
                    "chunk_index": 0,
                    "chunk_total": 0,
                    "observables": compact_ai_candidates,
                    "observable_count": len(compact_ai_candidates),
                    "observable_total_count": len(compact_ai_candidates),
                },
                max_items=max_per_chunk,
                max_payload_bytes=max_payload_bytes,
            )
            metrics["chunk_count"] = len(chunks)
            if emit_event:
                emit_event(
                    "job.phase_changed",
                    f"intelligence_review_{bucket}",
                    f"Inteligencia {bucket}",
                    f"Se revisan con IA {len(ai_candidates)} observables ambiguos de {bucket}.",
                    None,
                    "info",
                    {"bucket": bucket, "observable_count": len(ai_candidates), "chunk_count": len(chunks)},
                )
            chunk_offset = 0
            for index, chunk in enumerate(chunks, start=1):
                internal_chunk = ai_candidates[chunk_offset : chunk_offset + len(chunk)]
                chunk_offset += len(chunk)
                chunk_payload = {
                    **seed_payload,
                    "chunk_index": index,
                    "chunk_total": len(chunks),
                    "observable_count": len(chunk),
                    "observable_total_count": len(ai_candidates),
                    "observables": chunk,
                }
                payload_size = _payload_size_bytes(chunk_payload)
                metrics["payload_bytes_total"] = int(metrics.get("payload_bytes_total") or 0) + payload_size
                codex_result = run_codex_intelligence_review(
                    category=bucket,
                    artifact_type=_artifact_type_for_codex(artifact_type),
                    artifact_path=artifact_path,
                    payload=chunk_payload,
                    analysis_context=analysis_context,
                    emit_event=emit_event,
                    config=config,
                )
                parsed = _safe_json_object(str(codex_result.get("final_text") or ""))
                if parsed:
                    chunk_reviews.append(_normalize_codex_review(bucket, {"raw_path": raw_path, "observables": internal_chunk}, parsed))
                else:
                    chunk_reviews.append(_build_fallback_review(bucket, {"raw_path": raw_path, "observables": internal_chunk}))
        ai_review = _consolidate_chunk_reviews(bucket, raw_path, chunk_reviews) if chunk_reviews else None
        metrics["selected_by_ai_count"] = int((ai_review or {}).get("selected_count") or 0)
        metrics["discarded_by_ai_count"] = int((ai_review or {}).get("discarded_count") or 0)
        prefilter["metrics"] = metrics
        review = _merge_prefilter_and_ai_reviews(
            bucket=bucket,
            raw_path=raw_path,
            prefilter=prefilter,
            ai_review=ai_review,
        )
        reviews[bucket] = review
        prefilter_summary["buckets"][bucket] = {
            "raw_count": int(metrics.get("raw_count") or 0),
            "skipped_known_noise_count": int(metrics.get("skipped_known_noise_count") or 0),
            "accepted_deterministically_count": int(metrics.get("accepted_deterministically_count") or 0),
            "sent_to_ai_count": int(metrics.get("sent_to_ai_count") or 0),
            "selected_by_ai_count": int(metrics.get("selected_by_ai_count") or 0),
            "discarded_by_ai_count": int(metrics.get("discarded_by_ai_count") or 0),
            "final_selected_count": int(review.get("selected_count") or 0),
            "final_discarded_count": int(review.get("discarded_count") or 0),
        }
        ai_budget_metrics["buckets"][bucket] = {
            "raw_count": int(metrics.get("raw_count") or 0),
            "sent_to_ai_count": int(metrics.get("sent_to_ai_count") or 0),
            "chunk_count": int(metrics.get("chunk_count") or 0),
            "payload_bytes_total": int(metrics.get("payload_bytes_total") or 0),
        }
        ai_budget_metrics["payload_bytes_total"] = int(ai_budget_metrics.get("payload_bytes_total") or 0) + int(
            metrics.get("payload_bytes_total") or 0
        )

    summary_payload = _build_summary_payload(
        report=report,
        analysis=analysis,
        reviews=reviews,
        prefilter_summary=prefilter_summary,
        ai_budget_metrics=ai_budget_metrics,
    )
    if emit_event:
        emit_event(
            "job.phase_changed",
            "intelligence_summary",
            "Resumen de inteligencia",
            "Se consolida la inteligencia especializada por bucket.",
            None,
            "info",
            {"review_buckets": sorted(reviews.keys())},
        )
    codex_summary_result = run_codex_intelligence_summary(
        artifact_type=_artifact_type_for_codex(artifact_type),
        artifact_path=artifact_path,
        payload=summary_payload,
        analysis_context=analysis_context,
        emit_event=emit_event,
        config=config,
    )
    summary = _safe_json_object(str(codex_summary_result.get("final_text") or "")) or _build_summary_fallback(reviews)
    if "source" not in summary:
        summary["source"] = "codex"
    return {
        "reviews": reviews,
        "summary": summary,
        "prefilter_summary": prefilter_summary,
        "ai_budget_metrics": ai_budget_metrics,
        "prefilter_artifacts": prefilter_artifacts,
        "observable_cleaning_summary": observable_cleaning_summary,
    }
