from __future__ import annotations

import base64
import binascii
import hashlib
import html
import io
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unicodedata
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP
from scanner_mcp.analysis import persist_analysis_outputs as _persist_analysis_outputs
from scanner_mcp.config import (
    PLATFORM_LOCAL_CONFIG_PATH,
    SCANNER_EXAMPLE_CONFIG_PATH,
    SCANNER_LOCAL_CONFIG_PATH,
    SCANNER_ROOT,
    load_platform_embedded_apk_review_config,
    load_platform_intelligence_config,
    load_platform_materialization_config,
    load_platform_secret_scan_config,
    load_scanner_config,
    normalize_artifact_type,
    validate_supported_extension,
)
from scanner_mcp.mobsf import (
    MOBSF_EXAMPLE_CONFIG_PATH,
    MOBSF_LOCAL_CONFIG_PATH,
    load_mobsf_config,
    mobsf_healthcheck_data,
    run_mobsf_static_analysis,
)
from scanner_mcp.results_store import (
    annotate_report_metadata as _annotate_report_metadata,
    persist_run_artifacts as _store_persist_run_artifacts,
    sanitize_artifact_name as _sanitize_store_artifact_name,
    write_persisted_readme as _store_write_persisted_readme,
)
from scanner_mcp.vulnerability_rules import evaluate_android_vulnerabilities

OUTPUT_ROOT = Path("/tmp/scanner-mcp")
OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
STATIC_BINARY_ANALYSIS_PLAYBOOK = SCANNER_ROOT / "learn" / "binary_analysis_patterns_codex.md"
MAX_FIRMWARE_EMBEDDED_ELFS = 12
MAX_FIRMWARE_APKS = 24
MAX_FIRMWARE_APEX = 24
FIRMWARE_SBOM_TIMEOUT_SECONDS = 1200
FIRMWARE_OTA_TIMEOUT_SECONDS = 3600

TEXT_FILE_SIZE_LIMIT = 10 * 1024 * 1024
FINDINGS_PER_KIND_LIMIT = 200
SECRET_SCAN_DEFAULT_MAX_BINARY_STRINGS = FINDINGS_PER_KIND_LIMIT * 500
SECRET_SCAN_DEFAULT_MAX_BINARY_STRINGS_BYTES = 32 * 1024 * 1024
TRUFFLEHOG_RESULTS_LIMIT = 100
GITLEAKS_RESULTS_LIMIT = 100
GITLEAKS_CONFIG = SCANNER_ROOT / "rules" / "gitleaks.toml"
SECRET_SCAN_ROOT_GENERATED_FILES = {
    "README.md",
    "analysis.json",
    "analysis.md",
    "persisted-path-map.json",
    "report.json",
    "run.log",
}
READABLE_ROOT_DIRNAME = "readable"
SCRIPT_RESULTS_DIRNAME = "script-results"
AI_RESULTS_DIRNAME = "ai-results"
APK_SECRET_SCAN_PRIMARY_DIRS = {READABLE_ROOT_DIRNAME}
FIRMWARE_SECRET_SCAN_PRIMARY_DIRS = {READABLE_ROOT_DIRNAME}
NOISE_DOMAINS = {
    "cordova.apache.org",
    "curl.se",
    "docs.sentry.io",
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
SKIP_EXTENSIONS = {
    ".aar",
    ".bin",
    ".cer",
    ".class",
    ".dat",
    ".db",
    ".dex",
    ".gif",
    ".gz",
    ".ico",
    ".jar",
    ".jpeg",
    ".jpg",
    ".mp3",
    ".mp4",
    ".ogg",
    ".otf",
    ".pdf",
    ".png",
    ".so",
    ".svgz",
    ".ttf",
    ".wav",
    ".webp",
    ".woff",
    ".woff2",
    ".zip",
}
TEXT_EXTENSIONS = {
    ".css",
    ".html",
    ".java",
    ".js",
    ".json",
    ".properties",
    ".smali",
    ".txt",
    ".xml",
    ".yml",
}
FIRMWARE_TEXT_EXTENSIONS = {
    ".cfg",
    ".cnf",
    ".conf",
    ".crt",
    ".dat",
    ".desc",
    ".ini",
    ".key",
    ".list",
    ".map",
    ".pem",
    ".service",
    ".skl",
    ".sh",
    ".prop",
    ".rc",
}
SECRET_SCAN_TEXT_EXTENSIONS = TEXT_EXTENSIONS | FIRMWARE_TEXT_EXTENSIONS | {
    ".cfg",
    ".conf",
    ".crt",
    ".csv",
    ".env",
    ".gradle",
    ".ini",
    ".key",
    ".kt",
    ".kts",
    ".list",
    ".log",
    ".manifest",
    ".md",
    ".pem",
    ".plist",
    ".properties",
    ".rc",
    ".toml",
}
FIRMWARE_CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der"}
FIRMWARE_KEYSTORE_EXTENSIONS = {".p12", ".pfx", ".jks", ".keystore", ".bks"}
SECRET_SCAN_SENSITIVE_EXTENSIONS = (
    FIRMWARE_CERT_EXTENSIONS
    | FIRMWARE_KEYSTORE_EXTENSIONS
    | {".conf", ".cfg", ".env", ".ini", ".key", ".plist", ".properties", ".prop", ".rc"}
)
SECRET_SCAN_ARCHIVE_EXTENSIONS = {
    ".apk", ".apex", ".jar", ".tar", ".tgz", ".zip",
    ".msix", ".appx", ".msixbundle", ".appxbundle",
}
SECRET_SCAN_ARCHIVE_NAMES = {"payload.bin"}
SECRET_SCAN_CONTAINER_MARKERS = {
    "android-ota",
    "apktool",
    "container-input",
    "extract",
    "jadx",
    "materialized",
    "mnt",
    "rootfs",
    "rootfs-mounts",
}
SECRET_SCAN_MIN_BINARY_STRING_LENGTH = 6
SECRET_SCAN_MAX_TEXT_BYTES = 16 * 1024 * 1024
FLOSS_DIRECT_MAX_FILE_BYTES = 0x1000000
BINARY_DIRECT_TOOL_CONTAINER_TYPES = {"msi", "msix", "appx", "msixbundle", "appxbundle"}
WINDOWS_PACKAGE_TYPES = {"msix", "appx", "msixbundle", "appxbundle"}
MAX_WINDOWS_PACKAGE_PE_ANALYSES = 12
MAX_WINDOWS_PACKAGE_DEEP_PE_ANALYSES = 4
MAX_WINDOWS_PACKAGE_METADATA_BYTES = 4 * 1024 * 1024
MAX_WINDOWS_PACKAGE_SIGNATURE_BYTES = 16 * 1024 * 1024
MAX_WINDOWS_PACKAGE_PE_BYTES = 32 * 1024 * 1024
FIRMWARE_BOOT_IMAGE_NAMES = {"boot.img", "init_boot.img", "vendor_boot.img"}
ANDROID_OTA_MARKER_NAMES = {
    "payload.bin",
    "payload_properties.txt",
    "vbmeta.img",
    "vbmeta_system.img",
    "boot.img",
    "init_boot.img",
    "vendor_boot.img",
}
ANDROID_OTA_MARKER_PATHS = {
    "META-INF/com/android/metadata",
}
ROUTER_ONT_HINTS = (
    "tr064",
    "tr069",
    "igd",
    "busybox",
    "jffs2",
    "squashfs",
    "ubifs",
    "gpon",
    "router",
    "ont",
    "hostapd",
    "/etc/init.d",
)
PACKAGED_AGENT_HINTS = (
    "install.sh",
    "parameters.sh",
    "agent.ini",
    "ba.state",
    "public.key",
    "mqtt",
    "downloads",
    "registries",
)
FIRMWARE_FAMILY_PREFERENCE = ("android_ota_ab", "router_ont_linux", "packaged_agent", "generic_blob")
URL_PATTERN = re.compile(r"(?:https?|wss?|mqtts?|ssl|tcp)://[^\s'\"<>\\`]+")
RELATIVE_ENDPOINT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(/(?:[A-Za-z0-9._~%:-]+(?:/[A-Za-z0-9._~%:-]+)*)/?(?:\?[^\s'\"<>`]+)?)"
)
MQTT_TOPIC_PATTERN = re.compile(r"\b(?:[A-Za-z0-9._+-]+/){1,}[A-Za-z0-9._+#*-]*/?\b")
HTTP_METHOD_PATTERN = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\b", re.IGNORECASE)
HTTP_REQUEST_LINE_PATTERN = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(/[^\s\"'<>`]+)\s+HTTP/1\.[01]\b",
    re.IGNORECASE,
)
HTTP_CONTEXT_PATTERN = re.compile(
    r"(?i)\b(?:http/1\.[01]|host:|content-type|authorization|accept|user-agent|origin|cookie|accept-encoding|transfer-encoding|base_url|endpoint|server|host=|posting|get(?:ting)?|requesting registry)\b"
)
WEBSOCKET_CONTEXT_PATTERN = re.compile(
    r"(?i)\b(?:upgrade:\s*websocket|connection:\s*upgrade|sec-websocket-[a-z-]+:|ws://|wss://)\b"
)
MQTT_CONTEXT_PATTERN = re.compile(
    r"(?i)\b(?:mqtt|mqtts|ssl://|publish|subscribe|unsubscribe|input_topics|mq_url|mq_port|clientid|topic)\b"
)
REPO_URL_PATTERN = re.compile(
    r"https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|[A-Za-z0-9.-]+\.visualstudio\.com)/[^\s'\"<>\\`]+"
)
DOMAIN_PATTERN = re.compile(r"(?<![@\w.-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?::\d+)?")
IP_PATTERN = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.])")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
PHONE_PATTERN = re.compile(r"(?<!\w)(?:\+?\d[\d(). \-]{7,}\d)(?!\w)")
USERNAME_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(?:user(?:name)?|login|account|owner)\b[^\"'\n]{0,32}[\"'](?P<value>[^\"'\n]{3,})[\"']"
)
ORGANIZATION_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(?:organization|organisation|company|tenant|issuer|brand|vendor)\b[^\"'\n]{0,32}[\"'](?P<value>[^\"'\n]{2,})[\"']"
)
DEVICE_IDENTIFIER_PATTERN = re.compile(
    r"(?i)\b(?:device[_-]?id|android[_-]?id|imei|serial(?:no)?|mac[_-]?address|thing[_-]?name|client[_-]?id)\b[^\"'\n]{0,32}[\"'](?P<value>[^\"'\n]{3,})[\"']"
)
PEM_PRIVATE_KEY_BLOCK_PATTERN = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+(?: [A-Z0-9]+)* )?PRIVATE KEY)-----[\s\S]{32,}?-----END (?P=label)-----",
    re.MULTILINE,
)
BASE64_CANDIDATE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])"
)
HEX_CANDIDATE_PATTERN = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{24,}(?![A-Fa-f0-9])")
SENSITIVE_FILE_REFERENCE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._/-])"
    r"(?P<value>(?:/[A-Za-z0-9._+%:-]+|[A-Za-z0-9._+%:-]+)"
    r"(?:/[A-Za-z0-9._+%:-]+)+"
    r"(?:\.(?:txt|conf|json|properties|pem|key|p12|pfx|jks|bks|keystore)(?:\.enc)?|\.enc))"
    r"(?![A-Za-z0-9._/-])",
    re.IGNORECASE,
)
SENSITIVE_FILE_BASENAME_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._/-])"
    r"(?P<value>[A-Za-z0-9][A-Za-z0-9._+%-]{1,180}"
    r"(?:\.(?:txt|conf|json|properties|pem|key|p12|pfx|jks|bks|keystore)(?:\.enc)?|\.enc))"
    r"(?![A-Za-z0-9._/-])",
    re.IGNORECASE,
)
ENCRYPTED_KEYSTORE_SUFFIXES = (
    ".p12.enc",
    ".pfx.enc",
    ".jks.enc",
    ".bks.enc",
    ".keystore.enc",
)
SECRET_FILE_TEXT_SUFFIXES = (
    ".txt",
    ".conf",
    ".cfg",
    ".json",
    ".properties",
    ".prop",
    ".ini",
    ".enc",
)
DECODED_KEYWORDS = (
    "http",
    "api",
    "auth",
    "token",
    "secret",
    "key",
    "github",
    "gitlab",
    "bitbucket",
    "sentry",
    "firebase",
    "aws",
    "bearer",
)
SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key_id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    "google_cloud_platform_oauth": re.compile(
        r"\b\d{6,}-[A-Za-z0-9_-]{20,}\.apps\.googleusercontent\.com\b"
    ),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    "sentry_dsn": re.compile(r"https?://[0-9a-fA-F]{8,}@[A-Za-z0-9.-]+/\d+"),
    "slack_token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "stripe_secret_key": re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    "authorization_basic": re.compile(r"(?i)\bbasic[ \t]+[A-Za-z0-9+/=]{16,}"),
    "authorization_bearer": re.compile(r"(?i)\bbearer[ \t]+[A-Za-z0-9\-._~+/]+=*"),
}
EMBEDDED_CREDENTIAL_URL_PATTERN = re.compile(r"https?://[^\s:@]+:[^\s@]+@[^\s\"'<>`]+")
QUOTED_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd)\b[^\"'\n]{0,40}[\"'](?P<value>[^\"'\n]{4,})[\"']"
)
CRYPTO_KEY_ASSIGNMENT_PATTERN = re.compile(
    r"\b(?:KEY|SECRET|IV)[A-Z0-9_]*\b\s*=\s*[\"'](?P<value>[^\"'\n]{8,})[\"']"
)
INLINE_SECRETKEYSPEC_PATTERN = re.compile(r"SecretKeySpec\s*\(\s*[\"'](?P<value>[^\"'\n]{8,})[\"']\.getBytes")
INLINE_IVSPEC_PATTERN = re.compile(r"IvParameterSpec\s*\(\s*[\"'](?P<value>[^\"'\n]{8,})[\"']\.getBytes")
SMALI_CONST_STRING_PATTERN = re.compile(r'const-string\s+[vp]\d+,\s+"(?P<value>[^"\n]{8,})"')
AAPT_PACKAGE_PATTERN = re.compile(r"^package:\s+name='([^']+)'", re.MULTILINE)
AAPT_LABEL_PATTERN = re.compile(r"^application-label(?:-[^:]+)?:'([^']+)'", re.MULTILINE)
MATERIALIZATION_CONTAINER_TYPE_BY_SUFFIX = {
    ".apk": "zip",
    ".apex": "zip",
    ".cab": "cab",
    ".jar": "zip",
    ".msi": "msi",
    ".msix": "zip",
    ".appx": "zip",
    ".msixbundle": "zip",
    ".appxbundle": "zip",
    ".tar": "tar",
    ".tgz": "tar",
    ".zip": "zip",
}
MATERIALIZATION_7Z_CONTAINER_TYPES = {"cab", "msi"}
MATERIALIZATION_IGNORED_MEMBER_MARKERS = (
    "microsoftedgewebview2runtimeinstaller.exe",
    "webview2runtimeinstaller.exe",
)
SYSTEM_PATH_PREFIXES = (
    "/bin",
    "/boot",
    "/data",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/system",
    "/system_ext",
    "/tmp",
    "/usr",
    "/var",
    "/vendor",
    "/product",
    "/odm",
    "/oem",
)
SYSTEM_PATH_SEGMENTS = {prefix.lstrip("/") for prefix in SYSTEM_PATH_PREFIXES}
PROCFS_SYSFS_PREFIXES = ("/proc", "/sys", "/dev")
SYSTEM_PATH_FRAGMENT_MARKERS = (":/bin/", ":/sbin/", ":/usr/", ":/lib/")
SYSTEM_BINARY_PATH_MARKERS = ("ld-uclibc", ".so", ".ko")
ENDPOINT_ROUTE_HINTS = (
    "/api/",
    "/auth/",
    "/oauth/",
    "/oauth2/",
    "/token",
    "/login",
    "/devices",
    "/orders",
    "/users",
    "/downloads",
    "/registries",
    "/registry",
    "/update",
)
RELATIVE_ENDPOINT_STRICT_PATTERNS = (
    re.compile(r"^/v\d+(?:/|$)", re.IGNORECASE),
    re.compile(
        r"^/(?:api|auth|oauth|oauth2|token|login|devices?|orders?|users?|downloads?|registr(?:y|ies)|update)(?:/|$)",
        re.IGNORECASE,
    ),
)
ENDPOINT_DOC_NOISE_MARKERS = ("/licenses/", "/docs/", "/reference/", "/wiki/", "/blob/")
ENDPOINT_STATIC_ASSET_SUFFIXES = (".css", ".js", ".png", ".jpg", ".jpeg", ".svg", ".woff", ".woff2")
MQTT_OPERATIONAL_TOKENS = (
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
MQTT_CONTEXT_STRONG_PATTERN = re.compile(
    r"(?i)\b(?:mqtt|mqtts|publish|subscribe|unsubscribe|input_topics|mq_url|mq_port|client[_-]?id|broker|topic)\b|ssl://"
)
MQTT_TOPIC_DENY_SEGMENTS = {
    "android",
    "androidx",
    "application",
    "com",
    "dalvik",
    "external",
    "form-data",
    "frameworks",
    "http",
    "https",
    "java",
    "javax",
    "json",
    "kotlin",
    "kotlinx",
    "libcore",
    "multipart",
    "org",
    "plain",
    "prebuilts",
    "rust",
    "sun",
    "xml",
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
MQTT_ROUTE_LIKE_PATTERN = re.compile(
    r"^(?:api|v\d+|auth|oauth|oauth2|token|login|devices?|orders?|users?|downloads?|registr(?:y|ies)|update)(?:/|$)",
    re.IGNORECASE,
)
MQTT_TOPIC_MAX_LENGTH = 160
MQTT_TOPIC_MAX_SEGMENT_LENGTH = 64
NETWORK_URL_SCHEMES = {"http", "https", "ws", "wss", "mqtt", "mqtts", "ssl", "tcp"}
STRUCTURED_CONFIG_KEY_VALUE_PATTERN = re.compile(
    r"^\s*[\"']?(?P<key>[A-Za-z0-9_.-]{2,96})[\"']?\s*[:=]\s*[\"']?(?P<value>[^\"'\r\n]{1,512})[\"']?\s*,?\s*$"
)
STRUCTURED_XML_STRING_PATTERN = re.compile(
    r"<string\b[^>]*\bname=[\"'](?P<key>[^\"']+)[\"'][^>]*>(?P<value>.*?)</string>",
    re.IGNORECASE | re.DOTALL,
)
STRUCTURED_JSON_OBJECT_PATTERN = re.compile(r"\{[\s\S]{8,4096}?\}")
STRUCTURED_XML_ARRAY_PATTERN = re.compile(
    r"<(?P<tag>string-array|array)\b[^>]*\bname=[\"'](?P<name>[^\"']+)[\"'][^>]*>(?P<body>.*?)</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
STRUCTURED_XML_ITEM_PATTERN = re.compile(r"<item\b[^>]*>(?P<value>.*?)</item>", re.IGNORECASE | re.DOTALL)
STRUCTURED_NETWORK_KEY_TOKENS = (
    "api_url",
    "base_url",
    "broker",
    "check_in",
    "checkin",
    "endpoint",
    "gateway",
    "host",
    "hostname",
    "path",
    "port",
    "protocol",
    "mq_port",
    "mq_url",
    "mqtt",
    "request_path",
    "route",
    "scheme",
    "server",
    "socket",
    "topic",
    "upload_url",
    "uri",
    "url",
    "websocket",
)
STRUCTURED_AUTH_KEY_TOKENS = (
    "api_key",
    "apikey",
    "authorization",
    "ca_root",
    "cert",
    "certificate",
    "client_secret",
    "decrypt_key",
    "key",
    "keystore",
    "passphrase",
    "passwd",
    "password",
    "pem",
    "private_key",
    "secret",
    "token",
)
STRUCTURED_ENV_HINT_TOKENS = ("prod", "production", "preprod", "staging", "stage", "dev", "demo", "test", "uat", "qa")
OPERATIONAL_CONTEXT_EXTRA_KEYS = (
    "config_context",
    "config_group_id",
    "environment_hint",
    "operational_correlation",
    "usage_evidence",
    "auth_material_refs",
    "config_keys",
)
BIDI_CONTROL_CHARS = dict.fromkeys(
    ord(char)
    for char in (
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    )
)

mcp = FastMCP(
    "scanner-mcp",
    instructions=(
        "Automates scanner tooling workflows in this WSL environment. "
        "Use these tools to validate lanes and perform deeper APK static analysis."
    ),
    json_response=True,
)

LOCAL_TOOL_PROBES: dict[str, list[str]] = {
    "apkleaks": ["-h"],
    "unblob": ["--version"],
    "capa": ["--version"],
    "floss": ["--help"],
    "gitleaks": ["version"],
    "mitmproxy": ["--version"],
    "bundletool": ["version"],
    "payload-dumper-go": ["--help"],
    "syft": ["version"],
    "grype": ["version"],
}

SYSTEM_TOOL_PROBES: dict[str, list[str]] = {
    "ghidra": [],
    "jadx": [],
    "apktool": [],
    "trufflehog": ["--version"],
    "radare2": ["-v"],
    "yara": ["--version"],
    "binwalk": ["--help"],
    "adb": ["version"],
    "tshark": ["--version"],
    "simg2img": [],
    "fsck.erofs": ["--help"],
    "debugfs": ["-V"],
    "lz4": ["--version"],
    "cpio": ["--version"],
    "unzip": ["-v"],
    "aapt": ["version"],
    "apkanalyzer": ["--help"],
    "openssl": ["version"],
    "avbtool": ["version"],
    "unpack_bootimg.py": ["--help"],
}


def _resolve_file(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"File not found: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"Path is not a file: {resolved}")
    return resolved


def _make_run_dir(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=f"{prefix}-", dir=str(OUTPUT_ROOT)))


def _sanitize_artifact_name(name: str | None, fallback: str = "unknown-app") -> str:
    return _sanitize_store_artifact_name(name, fallback=fallback)


def _load_runtime_scanner_config() -> dict[str, Any]:
    loaded = load_scanner_config()
    if not loaded["ok"]:
        raise ValueError("invalid_scanner_config: " + "; ".join(loaded["errors"]))
    return loaded["config"]


def _require_project_name(project_name: str) -> str:
    normalized = str(project_name or "").strip()
    if not normalized:
        raise ValueError("project_name_required")
    return normalized


def _validate_lane_input(path: Path, lane_name: str, config: dict[str, Any]) -> None:
    validate_supported_extension(path, lane_name, config)


def _apply_results_metadata(report: dict[str, Any], *, project_name: str, config: dict[str, Any]) -> dict[str, Any]:
    return _annotate_report_metadata(report, project_name=project_name, config=config)


def _infer_binary_artifact_type(sample: Path) -> str:
    suffix = sample.suffix.lower()
    if suffix == ".dll":
        return "dll"
    if suffix == ".msi":
        return "msi"
    if suffix in {".msix", ".appx", ".msixbundle", ".appxbundle"}:
        return suffix.lstrip(".")
    return "exe"


def _write_persisted_readme(dest_dir: Path, report: dict[str, Any]) -> None:
    _store_write_persisted_readme(dest_dir, report)


def _persist_run_artifacts(
    run_dir: Path,
    report: dict[str, Any],
    *,
    artifacts_root: Path | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, str]:
    config = config or _load_runtime_scanner_config()
    return _store_persist_run_artifacts(
        run_dir,
        report,
        config=config,
        artifacts_root=artifacts_root,
    )


def _generate_analysis_outputs(run_dir: Path, report: dict[str, Any]) -> dict[str, str]:
    return _persist_analysis_outputs(run_dir, report)


def _normalize_endpoints_contract(report: dict[str, Any]) -> None:
    findings = report.get("findings") or {}
    if isinstance(findings, dict):
        merged_endpoints = _filter_noise_value_findings(
            _merge_value_findings(findings.get("endpoints", []), findings.get("api_endpoints", []))
        )
        if merged_endpoints or "api_endpoints" in findings or "endpoints" in findings:
            findings["endpoints"] = merged_endpoints
        findings.pop("api_endpoints", None)
    summary = report.get("summary") or {}
    if isinstance(summary, dict):
        if "endpoints_count" in summary or "api_endpoints_count" in summary or isinstance(findings, dict):
            summary["endpoints_count"] = len((findings.get("endpoints") or [])) if isinstance(findings, dict) else int(
                summary.get("endpoints_count", summary.get("api_endpoints_count", 0)) or 0
            )
        summary.pop("api_endpoints_count", None)
    observable_inventory = report.get("observable_inventory") or {}
    if isinstance(observable_inventory, dict):
        merged_inventory = list(observable_inventory.get("endpoints") or []) + list(observable_inventory.get("api_endpoints") or [])
        if merged_inventory or "api_endpoints" in observable_inventory or "endpoints" in observable_inventory:
            observable_inventory["endpoints"] = merged_inventory
        observable_inventory.pop("api_endpoints", None)
    observable_summary = report.get("observable_summary") or {}
    if isinstance(observable_summary, dict):
        observable_summary["endpoints_count"] = len((observable_inventory.get("endpoints") or [])) if isinstance(observable_inventory, dict) else int(
            observable_summary.get("endpoints_count", observable_summary.get("api_endpoints_count", 0)) or 0
        )
        observable_summary.pop("api_endpoints_count", None)


def _apply_analysis_outputs(run_dir: Path, report: dict[str, Any]) -> None:
    _normalize_endpoints_contract(report)
    report.setdefault("artifacts", {}).update(_generate_analysis_outputs(run_dir, report))


def _load_persisted_path_map(persisted_artifacts: dict[str, str]) -> dict[str, str]:
    path_map_path = str(persisted_artifacts.get("persisted_path_map_path") or "").strip()
    if path_map_path:
        try:
            loaded = json.loads(Path(path_map_path).read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return {str(key): str(value) for key, value in loaded.items()}
        except Exception:
            return {}
    return {}


def _readable_root(persisted_dir: Path) -> Path:
    return persisted_dir / READABLE_ROOT_DIRNAME


def _script_results_root(persisted_dir: Path) -> Path:
    return persisted_dir / SCRIPT_RESULTS_DIRNAME


def _script_tool_outputs_root(persisted_dir: Path) -> Path:
    return _script_results_root(persisted_dir) / "tool-outputs"


def _observable_results_root(persisted_dir: Path) -> Path:
    return _script_results_root(persisted_dir) / "observables"


def _observable_raw_root(persisted_dir: Path) -> Path:
    return _observable_results_root(persisted_dir) / "raw"


def _ai_results_root(persisted_dir: Path) -> Path:
    return persisted_dir / AI_RESULTS_DIRNAME


def _ai_intelligence_root(persisted_dir: Path) -> Path:
    return _ai_results_root(persisted_dir) / "intelligence"


def _ai_codex_root(persisted_dir: Path) -> Path:
    return _ai_results_root(persisted_dir) / "codex"


def _build_legacy_persisted_path_aliases(persisted_dir: Path, artifact_type: str) -> dict[str, str]:
    aliases: dict[str, str] = {}
    readable_root = _readable_root(persisted_dir)
    if readable_root.exists():
        for path in sorted(readable_root.rglob("*"), key=str):
            relative = path.relative_to(readable_root)
            if not relative.parts:
                continue
            if relative.parts[0] in {"jadx", "apktool", "rootfs", "rootfs-mounts"}:
                aliases[str(persisted_dir / relative)] = str(path)
            elif relative.parts[0] == "materialized":
                aliases[str(persisted_dir / "analysis-artifacts" / relative)] = str(path)
    tool_outputs_root = _script_tool_outputs_root(persisted_dir)
    if tool_outputs_root.exists():
        for path in sorted(tool_outputs_root.rglob("*"), key=str):
            relative = path.relative_to(tool_outputs_root)
            if not relative.parts:
                continue
            legacy_relative = (Path("analysis-artifacts") / relative) if artifact_type == "firmware" else relative
            aliases[str(persisted_dir / legacy_relative)] = str(path)
    return aliases


def _compact_path_rewrite_map(path_map: dict[str, str]) -> dict[str, str]:
    """Collapse file-level path maps into the smallest equivalent prefix map."""
    compact: dict[str, str] = {}
    if not path_map:
        return compact

    items = sorted(
        (
            (str(source).rstrip("/"), str(destination).rstrip("/"))
            for source, destination in path_map.items()
            if str(source).strip() and str(destination).strip()
        ),
        key=lambda item: (len(item[0]), item[0]),
    )
    for source, destination in items:
        redundant = False
        parent = str(Path(source).parent)
        while parent and parent != source:
            parent_destination = compact.get(parent)
            if parent_destination is not None:
                suffix = source[len(parent) :]
                if parent_destination.rstrip("/") + suffix == destination:
                    redundant = True
                break
            next_parent = str(Path(parent).parent)
            if next_parent == parent:
                break
            parent = next_parent
        if not redundant:
            compact[source] = destination
    return compact


def _prepare_path_rewrite_rules(path_map: dict[str, str]) -> tuple[tuple[str, str], ...]:
    compact_map = _compact_path_rewrite_map(path_map)
    return tuple(sorted(compact_map.items(), key=lambda item: len(item[0]), reverse=True))


def _rewrite_string_with_path_rules(value: str, rules: tuple[tuple[str, str], ...]) -> str:
    if not value or not rules:
        return value
    rewritten = value
    for source, destination in rules:
        if source and source in rewritten:
            rewritten = rewritten.replace(source, destination)
    return rewritten


def _rewrite_string_with_path_map(value: str, path_map: dict[str, str]) -> str:
    return _rewrite_string_with_path_rules(value, _prepare_path_rewrite_rules(path_map))


def _rewrite_object_paths_with_rules(value: Any, rules: tuple[tuple[str, str], ...]) -> Any:
    if isinstance(value, dict):
        for key, item in list(value.items()):
            value[key] = _rewrite_object_paths_with_rules(item, rules)
        return value
    if isinstance(value, list):
        for index, item in enumerate(list(value)):
            value[index] = _rewrite_object_paths_with_rules(item, rules)
        return value
    if isinstance(value, str):
        return _rewrite_string_with_path_rules(value, rules)
    return value


def _rewrite_object_paths(value: Any, path_map: dict[str, str]) -> Any:
    return _rewrite_object_paths_with_rules(value, _prepare_path_rewrite_rules(path_map))


def _rewrite_persisted_analysis_paths(report: dict[str, Any], persisted_artifacts: dict[str, str]) -> None:
    if not persisted_artifacts:
        return
    persisted_dir = Path(str(persisted_artifacts["persisted_dir"]))
    artifact_type = normalize_artifact_type(str(report.get("artifact", {}).get("type") or "artifact"))
    path_map = _load_persisted_path_map(persisted_artifacts)
    if path_map:
        _rewrite_object_paths(report, path_map)
    legacy_path_map = _build_legacy_persisted_path_aliases(persisted_dir, artifact_type)
    if legacy_path_map:
        _rewrite_object_paths(report, legacy_path_map)
    artifacts = report.setdefault("artifacts", {})
    artifacts["persisted_dir"] = str(persisted_dir)
    artifacts["persisted_report_path"] = str(persisted_dir / "report.json")
    artifacts["report_path"] = str(persisted_dir / "report.json")
    artifacts["analysis_json_path"] = str(persisted_dir / "analysis.json")
    artifacts["analysis_md_path"] = str(persisted_dir / "analysis.md")
    artifacts["run_dir"] = str(persisted_dir)
    artifacts["readable_dir"] = str(_readable_root(persisted_dir))
    artifacts["script_results_dir"] = str(_script_results_root(persisted_dir))
    artifacts["ai_results_dir"] = str(_ai_results_root(persisted_dir))
    for collection_name in ("apk_inventory", "apex_inventory", "cert_keystore_inventory"):
        collection = report.get(collection_name)
        if not isinstance(collection, list):
            continue
        for item in collection:
            if not isinstance(item, dict):
                continue
            path_value = str(item.get("path") or "").strip()
            if not path_value:
                continue
            try:
                item["relative_path"] = str(Path(path_value).resolve().relative_to(persisted_dir.resolve()))
            except Exception:
                continue
    report["embedded_artifact_catalog"] = _build_embedded_artifact_catalog(report)
    findings = report.setdefault("findings", {})

    if _post_persist_materialization_enabled(artifact_type):
        materialization = _run_materialization_phase(
            persisted_dir,
            artifact_type=artifact_type,
            report=report,
        )
        report["readable_material_registry"] = materialization["readable_material_registry"]
        report["materialization_coverage"] = materialization["materialization_coverage"]
    else:
        report["readable_material_registry"] = []
        report["materialization_coverage"] = {
            "total_entries": 0,
            "materialized_entries": 0,
            "blocked_entries": 0,
            "error_entries": 0,
            "total_files": 0,
            "materialized_files": 0,
            "blocked_files": 0,
            "error_files": 0,
            "uncovered_files": 0,
            "by_material_type": {},
            "by_parser_tool": {},
            "total_extracted_bytes": 0,
            "skipped": True,
            "skipped_reason": f"post_persist_materialization_disabled_for_{artifact_type}",
        }

    if _post_persist_secret_rescan_enabled(artifact_type):
        secret_scan = _run_exhaustive_secret_scan(
            persisted_dir,
            artifact_type=artifact_type,
            report=report,
        )
        report["file_inventory"] = secret_scan["file_inventory"]
        report["secret_scan_layers_run"] = secret_scan["secret_scan_layers_run"]
        report["secret_scan_coverage"] = secret_scan["secret_scan_coverage"]
        report["secret_scan_summary"] = secret_scan["secret_scan_summary"]
        report["blocked_items"] = secret_scan["blocked_items"]
        report["high_value_secret_files"] = secret_scan["high_value_secret_files"]
        findings["domains"] = _filter_noise_value_findings(
            _merge_value_findings(findings.get("domains", []), secret_scan["findings"].get("domains", []))
        )
        findings["urls"] = _filter_noise_value_findings(
            _merge_value_findings(findings.get("urls", []), secret_scan["findings"].get("urls", []))
        )
        findings["repo_urls"] = _merge_value_findings(
            findings.get("repo_urls", []),
            secret_scan["findings"].get("repo_urls", []),
        )
        findings["endpoints"] = _filter_noise_value_findings(
            _merge_value_findings(
                findings.get("endpoints", []),
                findings.get("api_endpoints", []),
                secret_scan["findings"].get("endpoints", []),
                secret_scan["findings"].get("api_endpoints", []),
            )
        )
        findings["api_endpoints"] = _filter_noise_value_findings(
            _merge_value_findings(findings.get("api_endpoints", []), secret_scan["findings"].get("api_endpoints", []))
        )
        findings["candidate_secrets"] = _merge_candidate_secret_findings(
            findings.get("candidate_secrets", []),
            secret_scan["findings"].get("candidate_secrets", []),
        )
        findings["ips"] = _merge_value_findings(
            findings.get("ips", []),
            secret_scan["findings"].get("ips", []),
        )
    else:
        report["file_inventory"] = list(report.get("file_inventory") or [])
        report["secret_scan_layers_run"] = list(report.get("secret_scan_layers_run") or [])
        report["secret_scan_coverage"] = report.get("secret_scan_coverage") or {
            "total_files": 0,
            "analyzed_files": 0,
            "blocked_files": 0,
            "error_files": 0,
            "skipped_files": 0,
            "uncovered_files": 0,
            "by_layer": {},
            "by_kind": {},
            "skipped": True,
            "skipped_reason": f"post_persist_secret_rescan_disabled_for_{artifact_type}",
        }
        report["secret_scan_summary"] = report.get("secret_scan_summary") or {
            "candidate_secrets_count": len(findings.get("candidate_secrets", []) or []),
            "files_with_candidate_secrets": 0,
            "blocked_items_count": 0,
            "high_value_secret_files_count": len(report.get("cert_keystore_inventory", []) or []),
            "skipped": True,
            "skipped_reason": f"post_persist_secret_rescan_disabled_for_{artifact_type}",
        }
        report["blocked_items"] = list(report.get("blocked_items") or [])
        report["high_value_secret_files"] = list(report.get("high_value_secret_files") or [])

    _normalize_endpoints_contract(report)
    findings = report.setdefault("findings", {})
    summary = report.setdefault("summary", {})
    summary["domains_count"] = len(findings.get("domains", []))
    summary["ips_count"] = len(findings.get("ips", []))
    summary["urls_count"] = len(findings.get("urls", []))
    summary["repo_urls_count"] = len(findings.get("repo_urls", []))
    summary["endpoints_count"] = len(findings.get("endpoints", []))
    summary["candidate_secrets_count"] = len(findings.get("candidate_secrets", []))
    summary["secret_scan_blocked_items_count"] = len(report.get("blocked_items", []))
    summary["secret_scan_high_value_files_count"] = len(report.get("high_value_secret_files", []))
    artifacts.update(_persist_observable_raw_outputs(persisted_dir, report))
    observables = _build_observable_inventory(report)
    report["observable_inventory"] = observables["observable_inventory"]
    report["observable_summary"] = observables["observable_summary"]
    observable_summary_path = str(artifacts.get("observable_summary_path") or "").strip()
    if observable_summary_path:
        raw_paths = artifacts.get("observable_raw_paths")
        raw_counts: dict[str, int] = {}
        if isinstance(raw_paths, dict):
            for bucket_name, raw_path in raw_paths.items():
                try:
                    raw_counts[str(bucket_name)] = sum(
                        1 for line in Path(str(raw_path)).read_text(encoding="utf-8").splitlines() if line.strip()
                    )
                except OSError:
                    raw_counts[str(bucket_name)] = 0
        Path(observable_summary_path).write_text(
            json.dumps(
                {
                    "raw_counts": raw_counts,
                    "merged_summary": observables["observable_summary"],
                },
                indent=2,
                ensure_ascii=True,
            ),
            encoding="utf-8",
        )
    _apply_analysis_outputs(persisted_dir, report)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _truncate(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...<truncated>..."


def _run(command: list[str], *, cwd: Path | None = None, timeout: int = 300) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "ok": completed.returncode == 0,
            "exit_code": completed.returncode,
            "stdout": _truncate(completed.stdout),
            "stderr": _truncate(completed.stderr),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": _truncate(exc.stdout or ""),
            "stderr": _truncate(exc.stderr or ""),
            "error": f"timeout after {timeout}s",
        }
    except FileNotFoundError as exc:
        missing = str(command[0]) if command else str(exc.filename or "")
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": "",
            "stderr": f"missing executable: {missing}",
            "error": f"missing executable: {missing}",
        }


def _run_full(command: list[str], *, cwd: Path | None = None, timeout: int = 300) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "ok": completed.returncode == 0,
            "exit_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "error": f"timeout after {timeout}s",
        }
    except FileNotFoundError as exc:
        missing = str(command[0]) if command else str(exc.filename or "")
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": "",
            "stderr": f"missing executable: {missing}",
            "error": f"missing executable: {missing}",
        }


def _write_tool_log(log_path: Path, result: dict[str, Any]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    command = " ".join(str(part) for part in result.get("command", []))
    log_path.write_text(
        "\n".join(
            [
                f"command: {command}",
                f"exit_code: {result.get('exit_code')}",
                f"ok: {result.get('ok')}",
                f"error: {result.get('error') or ''}",
                "",
                "[stdout]",
                str(result.get("stdout") or ""),
                "",
                "[stderr]",
                str(result.get("stderr") or ""),
                "",
            ]
        ),
        encoding="utf-8",
        errors="ignore",
    )


def _run_logged_tool(
    command: list[str],
    *,
    log_path: Path,
    cwd: Path | None = None,
    timeout: int = 300,
) -> tuple[dict[str, Any], str]:
    try:
        full_result = _run_full(command, cwd=cwd, timeout=timeout)
    except OSError as exc:
        full_result = {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "error": str(exc),
        }
    _write_tool_log(log_path, full_result)
    diagnostic_text = "\n".join([str(full_result.get("stdout") or ""), str(full_result.get("stderr") or "")])
    result = dict(full_result)
    result["stdout"] = _truncate(str(full_result.get("stdout") or ""))
    result["stderr"] = _truncate(str(full_result.get("stderr") or ""))
    result["log_path"] = str(log_path)
    return result, diagnostic_text


def _count_files_matching(root: Path, *, suffix: str | None = None) -> int:
    if not root.exists():
        return 0
    count = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if suffix and path.suffix.lower() != suffix.lower():
            continue
        count += 1
    return count


def _summarize_jadx_result(
    result: dict[str, Any],
    diagnostic_text: str,
    *,
    mode: str,
    output_dir: Path,
    log_path: Path,
    output_retained: bool,
) -> dict[str, Any]:
    error_nodes = [
        match.group(1).strip()
        for match in re.finditer(r"(?m)^ERROR\s+-\s+Method:\s*(.+)$", diagnostic_text)
    ][:50]
    error_counts: list[int] = []
    for pattern in (r"finished with errors,\s*count:\s*(\d+)", r"(\d+)\s+errors occurred in following nodes"):
        error_counts.extend(int(match.group(1)) for match in re.finditer(pattern, diagnostic_text, flags=re.IGNORECASE))
    warnings_count = None
    if warnings_match := re.search(r"(?i)WARN\s+-\s+(\d+)\s+warnings?\b", diagnostic_text):
        warnings_count = int(warnings_match.group(1))
    unknown_classes_count = None
    if unknown_match := re.search(r"(?i)Found\s+(\d+)\s+references to unknown classes", diagnostic_text):
        unknown_classes_count = int(unknown_match.group(1))
    return {
        "mode": mode,
        "ok": bool(result.get("ok")),
        "exit_code": result.get("exit_code"),
        "log_path": str(log_path),
        "output_dir": str(output_dir) if output_retained else None,
        "output_retained": output_retained,
        "output_files_count": _count_files_matching(output_dir),
        "java_sources_count": _count_files_matching(output_dir, suffix=".java"),
        "errors_count": max(error_counts) if error_counts else len(error_nodes),
        "error_nodes": error_nodes,
        "warnings_count": warnings_count,
        "unknown_classes_count": unknown_classes_count,
    }


def _is_recoverable_jadx_decompilation_failure(result: dict[str, Any], diagnostic_text: str) -> bool:
    if result.get("ok"):
        return False
    if result.get("error"):
        return False
    return bool(
        result.get("exit_code") == 3
        or re.search(r"(?i)(finished with errors|errors occurred in following nodes)", diagnostic_text)
    )


def _run_jadx_with_recovery(apk: Path, run_dir: Path, output_dir: Path) -> dict[str, Any]:
    diagnostics_dir = run_dir / "jadx-diagnostics"
    primary_log = diagnostics_dir / "primary.log"
    primary_command = [_tool_command("jadx"), "--log-level", "error", "-d", str(output_dir), str(apk)]
    primary_result, primary_text = _run_logged_tool(primary_command, log_path=primary_log, timeout=900)
    primary_summary = _summarize_jadx_result(
        primary_result,
        primary_text,
        mode="default",
        output_dir=output_dir,
        log_path=primary_log,
        output_retained=True,
    )
    diagnostics: dict[str, Any] = {"primary": primary_summary}
    warnings: list[str] = []

    if not _is_recoverable_jadx_decompilation_failure(primary_result, primary_text):
        primary_result["jadx_diagnostics"] = diagnostics
        primary_result["warnings"] = warnings
        return primary_result

    fallback_output = diagnostics_dir / "fallback-output"
    if fallback_output.exists():
        shutil.rmtree(fallback_output)
    fallback_log = diagnostics_dir / "fallback.log"
    fallback_command = [
        _tool_command("jadx"),
        "--log-level",
        "error",
        "--no-res",
        "--decompilation-mode",
        "fallback",
        "-d",
        str(fallback_output),
        str(apk),
    ]
    fallback_result, fallback_text = _run_logged_tool(fallback_command, log_path=fallback_log, timeout=900)
    fallback_summary = _summarize_jadx_result(
        fallback_result,
        fallback_text,
        mode="fallback",
        output_dir=fallback_output,
        log_path=fallback_log,
        output_retained=False,
    )
    diagnostics["fallback"] = fallback_summary
    if fallback_output.exists():
        shutil.rmtree(fallback_output)

    if not fallback_result.get("ok"):
        primary_result["jadx_diagnostics"] = diagnostics
        primary_result["fallback_exit_code"] = fallback_result.get("exit_code")
        primary_result["fallback_log_path"] = str(fallback_log)
        primary_result["warnings"] = warnings
        return primary_result

    errors_count = primary_summary.get("errors_count") or 0
    warning = (
        f"JADX default falló con exit_code={primary_result.get('exit_code')} "
        f"y {errors_count} errores de decompilación; modo fallback completó correctamente. "
        f"Log primario: {primary_log}; log fallback: {fallback_log}."
    )
    warnings.append(warning)
    recovered = dict(primary_result)
    recovered.update(
        {
            "ok": True,
            "exit_code": 0,
            "recovered_by_fallback": True,
            "primary_exit_code": primary_result.get("exit_code"),
            "fallback_exit_code": fallback_result.get("exit_code"),
            "fallback_log_path": str(fallback_log),
            "jadx_diagnostics": diagnostics,
            "warnings": warnings,
            "note": "Primary JADX decompilation failed; fallback mode completed successfully.",
        }
    )
    return recovered


def _check_tool(name: str, probe: list[str]) -> dict[str, Any]:
    path = shutil.which(name)
    result: dict[str, Any] = {
        "tool": name,
        "path": path,
        "available": bool(path),
    }
    if path and probe:
        result["probe"] = _run([name, *probe], timeout=60)
    return result


def _safe_json_load(path: Path) -> dict[str, Any] | list[Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def _safe_jsonl_load(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    items: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except Exception:
            continue
        if isinstance(parsed, dict):
            items.append(parsed)
    return items


def _looks_binary(path: Path) -> bool:
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True
    try:
        chunk = path.read_bytes()[:2048]
    except Exception:
        return True
    return b"\x00" in chunk


def _iter_text_files(
    roots: list[Path],
    *,
    allow_extensionless: bool = False,
    extra_extensions: set[str] | None = None,
) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    allowed_extensions = set(TEXT_EXTENSIONS)
    if extra_extensions:
        allowed_extensions.update(ext.lower() for ext in extra_extensions)
    for root in roots:
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else list(root.rglob("*"))
        for path in candidates:
            if not path.is_file() or path in seen:
                continue
            seen.add(path)
            try:
                if path.stat().st_size > TEXT_FILE_SIZE_LIMIT:
                    continue
            except OSError:
                continue
            suffix = path.suffix.lower()
            if suffix not in allowed_extensions and path.name != "AndroidManifest.xml":
                if not allow_extensionless or suffix:
                    continue
            try:
                chunk = path.read_bytes()[:4096]
            except Exception:
                continue
            if suffix in allowed_extensions and suffix in SKIP_EXTENSIONS:
                if b"\x00" in chunk or _printable_ratio(chunk) < 0.85:
                    continue
            elif _looks_binary(path):
                continue
            if allow_extensionless and not suffix:
                if _printable_ratio(chunk) < 0.92:
                    continue
            files.append(path)
    return files


def _load_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _normalize_static_scan_text(text: str) -> str:
    value = html.unescape(str(text or "")).replace("\\/", "/")
    value = value.translate(BIDI_CONTROL_CHARS)
    normalized = unicodedata.normalize("NFKD", value)
    normalized = "".join(char for char in normalized if unicodedata.category(char) != "Cf")
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii")
    return ascii_text if ascii_text.strip() else normalized


def _evidence_snippet(path: str, line: int, *, radius: int = 2) -> dict[str, Any] | None:
    target = Path(str(path))
    if not target.exists() or not target.is_file():
        return None
    if _is_binary_evidence_path(target):
        return None
    try:
        content = target.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None
    lines = content.splitlines()
    if not lines:
        return None
    target_line = max(1, int(line or 1))
    start_line = max(1, target_line - radius)
    end_line = min(len(lines), target_line + radius)
    excerpt = "\n".join(lines[start_line - 1 : end_line]).strip("\n")
    if not excerpt.strip():
        return None
    return {
        "start_line": start_line,
        "end_line": end_line,
        "text": excerpt,
        "focus_line": target_line,
    }


def _evidence_snippet_text(path: str, line: int) -> str:
    snippet = _evidence_snippet(path, line, radius=1)
    if not snippet:
        return ""
    return str(snippet.get("text") or "").strip()


BINARY_EVIDENCE_SUFFIXES = {
    ".aab",
    ".aar",
    ".apk",
    ".apex",
    ".bin",
    ".dex",
    ".elf",
    ".jar",
    ".jks",
    ".keystore",
    ".ko",
    ".p12",
    ".so",
    ".zip",
}


def _is_binary_evidence_path(path: Path | str) -> bool:
    target = Path(str(path))
    if target.suffix.lower() in BINARY_EVIDENCE_SUFFIXES:
        return True
    if not target.exists() or not target.is_file():
        return False
    try:
        head = target.read_bytes()[:4096]
    except Exception:
        return False
    if head.startswith((b"PK\x03\x04", b"\x7fELF", b"dex\n")):
        return True
    return b"\x00" in head and _printable_ratio(head) < 0.85


def _normalize_phone(value: str) -> str:
    normalized = re.sub(r"[^\d+]", "", value.strip())
    if normalized.startswith("00"):
        normalized = f"+{normalized[2:]}"
    return normalized


def _classify_ip_value(value: str) -> str:
    candidate = value.strip()
    if "-" in candidate or "/" in candidate:
        return "range"
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        if candidate.startswith("100.") and 64 <= int(candidate.split(".")[1]) <= 127:
            return "cgnat"
        return "private"
    if ip.is_reserved:
        return "reserved"
    return "public"


def _normalize_observable_value(kind: str, value: str) -> str:
    raw = _normalize_static_scan_text(str(value or "")).strip()
    if kind in {"domain", "subdomain"}:
        return _normalize_domain(raw)
    if kind in {"url", "api_endpoint", "repo_url"}:
        return _normalize_url(raw)
    if kind == "phone":
        return _normalize_phone(raw)
    return raw


def _normalize_url(value: str) -> str:
    return _normalize_static_scan_text(value).strip().rstrip(").,;:\"'`")


def _normalize_domain(value: str) -> str:
    normalized = _normalize_static_scan_text(value).strip().rstrip(").,;:\"'").lower()
    if re.fullmatch(r"[a-z0-9.-]+:\d+", normalized):
        return normalized.rsplit(":", 1)[0]
    return normalized


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _extract_host(value: str) -> str:
    parsed = urlparse(value if "://" in value else f"//{value}")
    host = parsed.hostname or parsed.netloc or value
    return _normalize_domain(host)


def _is_noise_url(value: str) -> bool:
    host = _extract_host(value)
    if host in NOISE_DOMAINS:
        return True
    lowered = value.lower()
    return any(
        marker in lowered
        for marker in (
            "curl.se/docs/",
            "gcc.gnu.org/bugs.html",
            "w3.org/",
            "schemas.android.com/",
        )
    )


def _is_templated_network_url(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in ("%s", "%d", "{host}", "{ip}"))


def _normalize_repo_url(value: str) -> str:
    cleaned = _normalize_url(value)
    match = re.match(
        r"^(https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|[A-Za-z0-9.-]+\.visualstudio\.com)/[A-Za-z0-9._/#-]+)",
        cleaned,
    )
    if match:
        return match.group(1).rstrip("/")
    return cleaned


def _domain_confidence(domain: str) -> str:
    if domain in NOISE_DOMAINS:
        return "low"
    if "turnosaloha.com" in domain or "sentry." in domain:
        return "high"
    return "medium"


def _is_likely_domain(domain: str) -> bool:
    candidate = domain.split("@")[-1].split(":")[0].lower()
    labels = [label for label in candidate.split(".") if label]
    if len(labels) < 2:
        return False
    if not any(len(label) >= 2 for label in labels[:-1]):
        return False
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        return False
    if not all(re.fullmatch(r"[a-z0-9-]{1,63}", label) for label in labels):
        return False
    tld = labels[-1]
    return tld in COMMON_TLDS


def _finding_priority(item: dict[str, Any]) -> tuple[int, int, str]:
    confidence_weight = {
        "high": 0,
        "medium": 1,
        "low": 2,
    }.get(str(item.get("confidence")), 3)
    value = str(item.get("value", ""))
    target_weight = 0 if "turnosaloha.com" in value else 1
    return (target_weight, confidence_weight, value)


def _should_keep_secret_candidate(kind: str, value: str) -> bool:
    normalized = value.strip()
    lowered = normalized.lower()
    if kind == "authorization_bearer":
        token = re.sub(r"(?i)^bearer\s+", "", normalized).strip()
        if "\n" in token or "\r" in token:
            return False
        if len(token) < 16 or token.isalpha():
            return False
        if any(noise in lowered for noise in ("authentication problem", "auth=bearer %s", "authorization: bearer %s")):
            return False
    if kind == "authorization_basic":
        token = re.sub(r"(?i)^basic\s+", "", normalized).strip()
        if "\n" in token or "\r" in token:
            return False
        if len(token) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=]+", token):
            return False
    return True


def _filter_noise_value_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    for item in items:
        kind = str(item.get("kind", ""))
        value = str(item.get("value", ""))
        if kind == "domain" and _normalize_domain(value) in NOISE_DOMAINS:
            continue
        if kind in {"url", "api_endpoint"} and _is_noise_url(value):
            continue
        filtered.append(item)
    return filtered


def _merge_finding_metadata(existing: dict[str, Any], incoming: dict[str, Any]) -> None:
    confidence_rank = {"low": 0, "medium": 1, "high": 2}
    incoming_confidence = str(incoming.get("confidence") or "")
    existing_confidence = str(existing.get("confidence") or "")
    if confidence_rank.get(incoming_confidence, -1) > confidence_rank.get(existing_confidence, -1):
        existing["confidence"] = incoming_confidence
    for key, value in incoming.items():
        if key in {"kind", "value", "source", "confidence", "location"} or value in (None, "", [], {}):
            continue
        if key in {"usage_evidence", "auth_material_refs", "config_keys"}:
            current = existing.setdefault(key, [])
            if not isinstance(current, list):
                current = [current]
                existing[key] = current
            for entry in value if isinstance(value, list) else [value]:
                if entry not in current:
                    current.append(entry)
            continue
        if key == "config_context" and isinstance(value, dict):
            current_context = existing.setdefault(key, {})
            if isinstance(current_context, dict):
                current_context.update({k: v for k, v in value.items() if v not in (None, "", [], {})})
            continue
        if key == "operational_correlation":
            existing[key] = bool(existing.get(key)) or bool(value)
            continue
        existing.setdefault(key, value)


def _append_finding(
    container: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    *,
    kind: str,
    value: str,
    source: str,
    path: Path,
    line: int,
    confidence: str,
    note: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    key = (kind, value)
    if key in seen:
        for existing in container:
            if str(existing.get("kind") or "") == kind and str(existing.get("value") or "") == value:
                incoming: dict[str, Any] = {"confidence": confidence}
                if note:
                    incoming["note"] = note
                if extra:
                    incoming.update(extra)
                _merge_finding_metadata(existing, incoming)
                return
        return
    if len(container) >= FINDINGS_PER_KIND_LIMIT:
        return
    seen.add(key)
    item: dict[str, Any] = {
        "kind": kind,
        "value": value,
        "source": source,
        "confidence": confidence,
        "verified": "format_only",
        "location": {
            "path": str(path),
            "line": line,
        },
    }
    if note:
        item["note"] = note
    if extra:
        item.update(extra)
    container.append(item)


def _normalize_secret_file_reference(value: str) -> str:
    normalized = _normalize_static_scan_text(str(value or "")).strip().replace("\\", "/")
    normalized = re.sub(r"^/{2,}", "/", normalized)
    return normalized.rstrip(".,;:)]}")


def _classify_sensitive_secret_artifact(value: str | Path) -> tuple[str, str] | None:
    raw = _normalize_secret_file_reference(str(value))
    if not raw:
        return None
    lowered = raw.lower()
    name = Path(lowered).name
    suffixes = "".join(Path(name).suffixes)

    if any(lowered.endswith(suffix) for suffix in ENCRYPTED_KEYSTORE_SUFFIXES):
        return "encrypted_client_keystore", "auth_material"
    if Path(name).suffix in FIRMWARE_KEYSTORE_EXTENSIONS:
        return "keystore", "auth_material"
    if re.search(r"(?:^|[-_.])api[-_]?key(?:[-_.]|$)", name):
        if name.endswith(".enc") or ".enc." in name:
            return "encrypted_api_key", "auth_material"
        return "plaintext_api_key_file", "auth_material"
    if any(token in name for token in ("passphrase", "password", "passwd", "pwd")) and (
        name.endswith(SECRET_FILE_TEXT_SUFFIXES) or ".txt." in name or ".properties." in name
    ):
        return "keystore_passphrase", "auth_material"
    if any(token in name for token in ("decrypt_key", "decrypt-key", "secret")) and name.endswith(SECRET_FILE_TEXT_SUFFIXES):
        return "secret_file", "auth_material"
    if suffixes.endswith(".key.enc") or (name.endswith(".key") and any(token in lowered for token in ("private", "privkey", "client", "device", "iot", "mqtt"))):
        return "private_key_material", "auth_material"
    return None


def _candidate_secret_finding_from_sensitive_file(
    value: str,
    *,
    source: str,
    path: Path,
    line: int = 1,
    note: str | None = None,
) -> dict[str, Any] | None:
    classification = _classify_sensitive_secret_artifact(value)
    if not classification:
        return None
    kind, sensitivity = classification
    normalized = _normalize_secret_file_reference(value)
    return {
        "kind": kind,
        "value": normalized,
        "source": source,
        "confidence": "high" if sensitivity == "auth_material" else "medium",
        "verified": "static_evidence",
        "location": {"path": str(path), "line": int(line or 1)},
        "note": note or "Sensitive authentication material path or filename detected",
        "sensitivity": sensitivity,
    }


def _scan_sensitive_file_references(
    text: str,
    *,
    source: str,
    path: Path,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
    note: str | None = None,
) -> None:
    for pattern in (SENSITIVE_FILE_REFERENCE_PATTERN, SENSITIVE_FILE_BASENAME_PATTERN):
        for match in pattern.finditer(text):
            value = _normalize_secret_file_reference(str(match.group("value") or ""))
            candidate = _candidate_secret_finding_from_sensitive_file(
                value,
                source=source,
                path=path,
                line=_line_for_offset(text, match.start()),
                note=note or "Sensitive file reference detected in static strings",
            )
            if not candidate:
                continue
            _append_finding(
                findings["candidate_secrets"],
                seen["candidate_secrets"],
                kind=str(candidate["kind"]),
                value=str(candidate["value"]),
                source=source,
                path=path,
                line=int((candidate.get("location") or {}).get("line") or 1),
                confidence=str(candidate.get("confidence") or "medium"),
                note=str(candidate.get("note") or ""),
                extra={
                    "sensitivity": str(candidate.get("sensitivity") or "auth_material"),
                    "verified": str(candidate.get("verified") or "static_evidence"),
                },
            )


def _collect_sensitive_file_secret_findings(roots: list[Path], *, source: str = "filesystem_inventory") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path in _iter_files(roots):
        candidate = _candidate_secret_finding_from_sensitive_file(
            path.name,
            source=source,
            path=path,
            line=1,
            note="Sensitive authentication material file discovered by filename",
        )
        if not candidate:
            continue
        key = (str(candidate.get("kind") or ""), str(path))
        if key in seen:
            continue
        seen.add(key)
        candidate["value"] = path.name
        findings.append(candidate)
    return findings


def _is_interesting_api_endpoint(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme in {"mqtt", "mqtts", "ws", "wss", "ssl", "tcp"} and parsed.netloc:
        return True
    if _is_templated_network_url(url) and (parsed.port or parsed.path not in {"", "/"}):
        return True
    host = parsed.netloc.lower()
    path = parsed.path.lower()
    if host.endswith("turnosaloha.com"):
        return True
    for keyword in (
        "api",
        "auth",
        "login",
        "oauth",
        "token",
        "upload",
        "record",
        "grabaciones",
        "sentry",
        "registry",
        "registries",
        "download",
        "downloads",
        "mqtt",
    ):
        if keyword in path or keyword in host:
            return True
    return False


def _endpoint_protocol_hint(value: str) -> str:
    lowered = str(value or "").strip().lower()
    parsed = urlparse(lowered if "://" in lowered else "")
    scheme = str(parsed.scheme or "")
    if scheme in {"http", "https"}:
        return "http"
    if scheme in {"ws", "wss"}:
        return "websocket"
    if scheme in {"mqtt", "mqtts", "ssl"}:
        return "mqtt"
    if scheme == "tcp":
        return "tcp"
    if lowered.startswith("/"):
        return "http"
    if "/" in lowered:
        return "mqtt"
    return "unknown"


def _candidate_context_window(text: str, start: int, end: int, *, radius: int = 240) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return text[left:right]


def _candidate_line_window(text: str, start: int, end: int) -> str:
    left = text.rfind("\n", 0, start) + 1
    right = text.find("\n", end)
    if right == -1:
        right = len(text)
    return text[left:right]


def _has_system_path_prefix(value: str) -> bool:
    lowered = str(value or "").strip().lower()
    return any(lowered == prefix or lowered.startswith(f"{prefix}/") for prefix in SYSTEM_PATH_PREFIXES)


def _looks_like_shell_fragment(value: str) -> bool:
    lowered = str(value or "").strip().lower()
    if any(marker in lowered for marker in SYSTEM_PATH_FRAGMENT_MARKERS):
        return True
    return bool(re.match(r"^/[a-z0-9._-]+:(?:/[^:\s]+)+$", lowered))


def _looks_like_system_binary_path(value: str) -> bool:
    lowered = str(value or "").strip().lower()
    return any(marker in lowered for marker in SYSTEM_BINARY_PATH_MARKERS)


def _looks_like_symbol_blob(value: str) -> bool:
    candidate = str(value or "").strip()
    if len(candidate) > MQTT_TOPIC_MAX_LENGTH:
        return True
    segments = [segment for segment in candidate.split("/") if segment]
    if any(len(segment) > MQTT_TOPIC_MAX_SEGMENT_LENGTH for segment in segments):
        return True
    if len(candidate) > 80 and re.search(r"[a-z][A-Z][A-Za-z]{12,}", candidate):
        return True
    return False


def _looks_like_code_namespace_path(value: str) -> bool:
    raw = str(value or "").strip()
    lowered = raw.lower()
    if re.match(r"^[A-Za-z0-9]{0,3}L[A-Za-z][A-Za-z0-9_]*/", raw):
        return True
    if re.match(r"^\d*l(?:android|androidx|com|org|java|javax|dalvik)/", lowered):
        return True
    segments = [segment for segment in lowered.split("/") if segment]
    if not segments:
        return False
    if segments[0] in MQTT_TOPIC_DENY_SEGMENTS:
        return True
    if len(segments) >= 3 and segments[0] in {"android", "androidx", "com", "org", "java", "javax", "kotlin", "kotlinx"}:
        return True
    return False


def _mqtt_topic_rejection_reason(topic: str, text: str) -> str:
    raw_value = str(topic or "").strip()
    value = raw_value.lower()
    if not value:
        return "empty_or_root_path"
    if value in {"network/map", "invoke-direct/range", "invoke-virtual/range"} or value.startswith("invoke-"):
        return "code_namespace_path"
    if value.startswith(("http://", "https://", "ws://", "wss://", "/")):
        return "not_mqtt_topic"
    if value.count("/") < 1:
        return "not_mqtt_topic"
    first_segment = value.split("/", 1)[0]
    if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,63}(?::\d+)?", first_segment):
        return "not_mqtt_topic"
    if value.startswith(MQTT_TRACE_EVENT_PREFIXES):
        return "non_operational_system_source"
    if value.startswith(MQTT_NON_OPERATIONAL_PATH_PREFIXES):
        return "non_operational_system_source"
    if value.startswith(MQTT_CODE_REFERENCE_PREFIXES) or any(prefix in value for prefix in ("system/security/",)):
        return "non_operational_system_source"
    if value.startswith(MQTT_DOCUMENTATION_PREFIXES):
        return "documentation_reference"
    if re.fullmatch(r"[a-z0-9]+s/device/driver", value):
        return "non_operational_system_source"
    if re.search(r"\.(?:c|cc|cpp|cxx|h|hpp|proto|rs)(?:$|[A-Z_/.-])", raw_value):
        return "non_operational_system_source"
    if _looks_like_symbol_blob(value):
        return "symbol_blob"
    if _looks_like_code_namespace_path(raw_value):
        return "code_namespace_path"
    if value.endswith((".html", ".htm", ".md", ".rst")) or any(marker in value for marker in ("github.com", "apache.org", "w3.org")):
        return "documentation_reference"
    segments = [segment for segment in value.split("/") if segment]
    if not segments:
        return "not_mqtt_topic"
    if segments[0] in SYSTEM_PATH_SEGMENTS:
        return "filesystem_path"
    if MQTT_ROUTE_LIKE_PATTERN.search(value):
        return "relative_network_route"
    if _looks_like_shell_fragment(value) or _looks_like_system_binary_path(value):
        return "filesystem_path"
    if any(segment in MQTT_TOPIC_DENY_SEGMENTS for segment in segments):
        return "code_namespace_path"
    if len(segments[0]) < 2:
        return "weak_mqtt_topic"
    lowered_text = str(text or "").lower()
    has_strong_context = bool(MQTT_CONTEXT_STRONG_PATTERN.search(lowered_text))
    has_operational_token = any(token in value for token in MQTT_OPERATIONAL_TOKENS)
    if not has_strong_context and not has_operational_token:
        return "weak_mqtt_topic"
    if has_operational_token and not has_strong_context and len(segments) < 3:
        return "weak_mqtt_topic"
    return ""


def _is_doc_or_asset_path(value: str) -> bool:
    lowered = str(value or "").strip().lower()
    if any(marker in lowered for marker in ENDPOINT_DOC_NOISE_MARKERS):
        return True
    return lowered.endswith(ENDPOINT_STATIC_ASSET_SUFFIXES)


def _has_exact_http_request_line(path_value: str, text: str) -> bool:
    lowered = str(path_value or "").strip().lower()
    for match in HTTP_REQUEST_LINE_PATTERN.finditer(text):
        if str(match.group(1) or "").strip().lower() == lowered:
            return True
    return False


def _has_route_hint(value: str) -> bool:
    lowered = str(value or "").strip().lower()
    return any(pattern.search(lowered) for pattern in RELATIVE_ENDPOINT_STRICT_PATTERNS) or any(
        token in lowered for token in ENDPOINT_ROUTE_HINTS
    )


def _relative_endpoint_signal_score(path_value: str, text: str) -> int:
    value = str(path_value or "").strip().lower()
    lowered_text = str(text or "").lower()
    score = 0
    if _has_exact_http_request_line(value, text):
        score += 6
    if HTTP_CONTEXT_PATTERN.search(text):
        score += 2
    if WEBSOCKET_CONTEXT_PATTERN.search(text):
        score += 2
    if URL_PATTERN.search(text):
        score += 2
    if _has_route_hint(value):
        score += 3
    if any(token in lowered_text for token in ("base_url", "endpoint", "server", "host=")):
        score += 1
    if _is_doc_or_asset_path(value):
        score -= 4
    if _has_system_path_prefix(value):
        score -= 10
    if value.startswith(PROCFS_SYSFS_PREFIXES):
        score -= 10
    if _looks_like_shell_fragment(value):
        score -= 10
    if _looks_like_system_binary_path(value):
        score -= 6
    return score


def _classify_slash_candidate(value: str, text: str) -> str:
    lowered = str(value or "").strip().lower()
    if not lowered:
        return "unknown_path"
    if "://" in lowered:
        return "absolute_network_url"
    if _looks_like_shell_fragment(lowered):
        return "shell_fragment"
    if lowered.startswith(PROCFS_SYSFS_PREFIXES):
        return "procfs_sysfs_path"
    if _has_system_path_prefix(lowered) or _looks_like_system_binary_path(lowered):
        return "filesystem_path"
    segments = [segment for segment in lowered.strip("/").split("/") if segment]
    if segments and segments[0] in SYSTEM_PATH_SEGMENTS:
        return "filesystem_path"
    if lowered.startswith("/"):
        if _relative_endpoint_signal_score(lowered, text) >= 4:
            return "relative_network_route"
        return "unknown_path"
    if "/" in lowered:
        rejection_reason = _mqtt_topic_rejection_reason(value, text)
        if not rejection_reason:
            return "mqtt_topic"
        if rejection_reason in {
            "symbol_blob",
            "code_namespace_path",
            "documentation_reference",
            "weak_mqtt_topic",
            "non_operational_system_source",
        }:
            return rejection_reason
    return "unknown_path"


def _evaluate_relative_endpoint_candidate(path_value: str, text: str) -> tuple[bool, str, str]:
    value = str(path_value or "").strip().lower()
    if not value or value in {"/", "//"}:
        return False, "unknown_path", "empty_or_root_path"
    if value in {"/string"} or value.startswith(("/smali/", "/res/", "/assets/")) or value.startswith("/invoke-"):
        return False, "unknown_path", "insufficient_network_signal"
    if _is_doc_or_asset_path(value):
        return False, "unknown_path", "doc_or_asset_noise"
    classification = _classify_slash_candidate(value, text)
    if classification in {"filesystem_path", "procfs_sysfs_path", "shell_fragment"}:
        return False, classification, "system_path_excluded"
    if classification == "relative_network_route":
        return True, classification, ""
    if _has_exact_http_request_line(value, text):
        return True, "relative_network_route", ""
    return False, classification, "insufficient_network_signal"


def _is_interesting_mqtt_topic(topic: str, text: str) -> bool:
    return not _mqtt_topic_rejection_reason(topic, text)


def _append_endpoint_rejection(
    container: list[dict[str, Any]] | None,
    seen: set[tuple[str, str, int, str, str]] | None,
    *,
    value: str,
    path: Path,
    line: int,
    rejection_reason: str,
    path_classification: str,
) -> None:
    if container is None or seen is None:
        return
    key = (value, str(path), line, rejection_reason, path_classification)
    if key in seen or len(container) >= FINDINGS_PER_KIND_LIMIT * 4:
        return
    seen.add(key)
    container.append(
        {
            "value": value,
            "source_path": str(path),
            "line": line,
            "rejection_reason": rejection_reason,
            "path_classification": path_classification,
        }
    )


def _append_endpoint_finding(
    container: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    *,
    value: str,
    source: str,
    path: Path,
    line: int,
    confidence: str,
    endpoint_shape: str,
    note: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    metadata = {
        "protocol_hint": _endpoint_protocol_hint(value),
        "endpoint_shape": endpoint_shape,
    }
    if extra:
        metadata.update(extra)
    _append_finding(
        container,
        seen,
        kind="endpoint",
        value=value,
        source=source,
        path=path,
        line=line,
        confidence=confidence,
        note=note,
        extra=metadata,
    )


def _structured_key_name(key: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", str(key or "").lower())).strip("_")


def _structured_key_has_token(key: str, tokens: tuple[str, ...]) -> bool:
    normalized = _structured_key_name(key)
    compact = normalized.replace("_", "")
    return any(token == normalized or token in normalized or token.replace("_", "") in compact for token in tokens)


def _structured_environment_hint(entries: list[dict[str, Any]]) -> str:
    for entry in entries:
        key = _structured_key_name(str(entry.get("key") or ""))
        value = str(entry.get("value") or "").lower()
        for token in STRUCTURED_ENV_HINT_TOKENS:
            if re.search(rf"(?:^|[_./:-]){re.escape(token)}(?:$|[_./:-])", key) or re.search(
                rf"(?:^|[_./:-]){re.escape(token)}(?:$|[_./:-])",
                value,
            ):
                return token
    return ""


def _structured_group_id(path: Path, group_name: str, line: int, entries: list[dict[str, Any]]) -> str:
    digest_input = json.dumps(
        {
            "path": str(path),
            "group": group_name,
            "line": line,
            "entries": [(entry.get("key"), str(entry.get("value") or "")[:160]) for entry in entries[:40]],
        },
        sort_keys=True,
        ensure_ascii=True,
    )
    return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]


def _flatten_structured_payload(payload: Any, *, prefix: str = "") -> list[tuple[str, str]]:
    flattened: list[tuple[str, str]] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            child_key = f"{prefix}_{key}" if prefix else str(key)
            flattened.extend(_flatten_structured_payload(value, prefix=child_key))
        return flattened
    if isinstance(payload, list):
        for index, value in enumerate(payload[:40]):
            child_key = f"{prefix}_{index}" if prefix else str(index)
            flattened.extend(_flatten_structured_payload(value, prefix=child_key))
        return flattened
    if payload is None:
        return []
    flattened.append((prefix, str(payload)))
    return flattened


def _parse_json_object_entries(raw_object: str) -> list[tuple[str, str]]:
    cleaned = _normalize_static_scan_text(raw_object).strip()
    candidates = [cleaned]
    if '\\"' in cleaned:
        candidates.append(cleaned.replace('\\"', '"'))
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return _flatten_structured_payload(parsed)
    return []


def _strip_structured_value(value: str) -> str:
    cleaned = _normalize_static_scan_text(value)
    cleaned = re.sub(r"<[^>]+>", "", cleaned)
    return cleaned.strip().strip(",").strip().strip("\"'")


def _inline_secret_kind_for_key(key: str, value: str) -> str:
    normalized_key = _structured_key_name(key)
    lowered_value = str(value or "").strip().lower()
    if "client_secret" in normalized_key:
        return "client_secret"
    if "decrypt" in normalized_key:
        return "decrypt_key"
    if "api_key" in normalized_key or "apikey" in normalized_key:
        return "api_key"
    if "keystore" in normalized_key and any(token in normalized_key for token in ("password", "passphrase", "passwd", "pwd")):
        return "cert_keystore_password"
    if any(token in normalized_key for token in ("passphrase", "password", "passwd", "pwd")):
        return "password"
    if "token" in normalized_key or "authorization" in normalized_key:
        return "token"
    if "private_key" in normalized_key or lowered_value.endswith((".key", ".key.enc")):
        return "private_key_material"
    if "cert" in normalized_key or lowered_value.endswith((".pem", ".crt", ".cer")):
        return "certificate"
    return "secret_file"


def _should_promote_inline_secret(key: str, value: str) -> bool:
    cleaned = str(value or "").strip()
    lowered = cleaned.lower()
    if len(cleaned) < 6:
        return False
    if lowered in {"true", "false", "null", "none", "prod", "production", "preprod", "staging", "dev", "demo", "test"}:
        return False
    if "://" in lowered and not _structured_key_has_token(key, STRUCTURED_AUTH_KEY_TOKENS):
        return False
    return _structured_key_has_token(key, STRUCTURED_AUTH_KEY_TOKENS)


def _structured_context_extra(
    *,
    group_id: str,
    group_name: str,
    group_format: str,
    entries: list[dict[str, Any]],
    network_keys: list[str],
    auth_refs: list[str],
    environment_hint: str,
) -> dict[str, Any]:
    config_keys = list(dict.fromkeys(str(entry.get("key") or "") for entry in entries if str(entry.get("key") or "").strip()))
    return {
        "config_group_id": group_id,
        "environment_hint": environment_hint,
        "operational_correlation": bool(network_keys and auth_refs),
        "config_keys": config_keys[:24],
        "auth_material_refs": list(dict.fromkeys(auth_refs))[:12],
        "usage_evidence": [
            "structured_config",
            *([f"environment:{environment_hint}"] if environment_hint else []),
            *([f"network_keys:{','.join(network_keys[:6])}"] if network_keys else []),
            *([f"auth_material_refs:{len(auth_refs)}"] if auth_refs else []),
        ],
        "config_context": {
            "format": group_format,
            "name": group_name,
            "keys": config_keys[:24],
            "network_keys": network_keys[:12],
            "auth_keys": [str(entry.get("key") or "") for entry in entries if _structured_key_has_token(str(entry.get("key") or ""), STRUCTURED_AUTH_KEY_TOKENS)][:12],
        },
    }


def _structured_entry_blocks(
    entries: list[dict[str, Any]],
    *,
    max_line_gap: int = 8,
    max_block_size: int = 80,
) -> list[list[dict[str, Any]]]:
    ordered = sorted(entries, key=lambda item: int(item.get("line") or 1))
    blocks: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    previous_line = 0
    for entry in ordered:
        line = int(entry.get("line") or 1)
        if current and (line - previous_line > max_line_gap or len(current) >= max_block_size):
            blocks.append(current)
            current = []
        current.append(entry)
        previous_line = line
    if current:
        blocks.append(current)
    return blocks


def _entry_values_for_urls(value: str) -> list[str]:
    values = [_normalize_url(match.group(0)) for match in URL_PATTERN.finditer(value)]
    stripped = _normalize_url(value)
    if "://" in stripped and stripped not in values:
        values.insert(0, stripped)
    return list(dict.fromkeys(candidate for candidate in values if candidate))


def _entry_host_value(value: str) -> str:
    cleaned = str(value or "").strip().strip("/")
    if not cleaned or "/" in cleaned or " " in cleaned:
        return ""
    parsed = urlparse(cleaned if "://" in cleaned else f"//{cleaned}")
    host = _normalize_domain(parsed.hostname or cleaned)
    return host if _is_likely_domain(host) else ""


def _append_structured_domain_from_url(
    *,
    url: str,
    source: str,
    path: Path,
    line: int,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
    extra: dict[str, Any],
) -> None:
    host = _extract_host(url)
    if host and not _is_ip_literal(host) and _is_likely_domain(host):
        _append_finding(
            findings["domains"],
            seen["domains"],
            kind="domain",
            value=host,
            source=source,
            path=path,
            line=line,
            confidence="high",
            extra=extra,
        )


def _structured_synthesized_endpoint(entries: list[dict[str, Any]], group_text: str) -> tuple[str, str]:
    scheme = ""
    host = ""
    port = ""
    route = ""
    protocol_hint = "unknown"
    for entry in entries:
        key = _structured_key_name(str(entry.get("key") or ""))
        raw_value = str(entry.get("value") or "").strip()
        value = raw_value.strip("/")
        lowered = value.lower()
        if key in {"scheme", "protocol", "transport"} and lowered in NETWORK_URL_SCHEMES:
            scheme = lowered
        if any(token in key for token in ("host", "hostname", "server", "broker")) and not host:
            host = _entry_host_value(value)
            if "mqtt" in key or "broker" in key:
                protocol_hint = "mqtt"
        if any(token in key for token in ("port", "mq_port")) and re.fullmatch(r"\d{2,5}", value):
            port = value
            if key == "mq_port":
                protocol_hint = "mqtt"
        if any(token in key for token in ("path", "route", "endpoint")) and raw_value.startswith("/") and not route:
            route = raw_value
    if not host:
        return "", "unknown"
    if not scheme:
        if protocol_hint == "mqtt" or MQTT_CONTEXT_STRONG_PATTERN.search(group_text):
            scheme = "ssl" if port == "8883" else "mqtt"
            protocol_hint = "mqtt"
        elif WEBSOCKET_CONTEXT_PATTERN.search(group_text):
            scheme = "wss"
            protocol_hint = "websocket"
        else:
            scheme = "https"
            protocol_hint = "http"
    if scheme in {"mqtt", "mqtts", "ssl"}:
        protocol_hint = "mqtt"
    elif scheme in {"ws", "wss"}:
        protocol_hint = "websocket"
    elif scheme in {"http", "https"}:
        protocol_hint = "http"
    endpoint = f"{scheme}://{host}{f':{port}' if port else ''}{route if route else ''}"
    return endpoint, protocol_hint


def _process_structured_config_group(
    entries: list[dict[str, Any]],
    *,
    source: str,
    path: Path,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
    group_name: str,
    group_format: str,
    base_line: int,
) -> None:
    entries = [
        {"key": str(entry.get("key") or ""), "value": _strip_structured_value(str(entry.get("value") or "")), "line": int(entry.get("line") or base_line)}
        for entry in entries
        if str(entry.get("key") or "").strip() and str(entry.get("value") or "").strip()
    ]
    if not entries:
        return
    network_entries = [
        entry
        for entry in entries
        if _structured_key_has_token(str(entry.get("key") or ""), STRUCTURED_NETWORK_KEY_TOKENS)
        or bool(_entry_values_for_urls(str(entry.get("value") or "")))
    ]
    auth_entries = [
        entry
        for entry in entries
        if _structured_key_has_token(str(entry.get("key") or ""), STRUCTURED_AUTH_KEY_TOKENS)
        or _classify_sensitive_secret_artifact(str(entry.get("value") or "")) is not None
    ]
    if not network_entries and not auth_entries:
        return
    network_keys = list(dict.fromkeys(_structured_key_name(str(entry.get("key") or "")) for entry in network_entries))
    auth_refs = [
        str(entry.get("value") or "")
        for entry in auth_entries
        if str(entry.get("value") or "").strip()
    ]
    group_id = _structured_group_id(path, group_name, base_line, entries)
    environment_hint = _structured_environment_hint(entries)
    common_extra = _structured_context_extra(
        group_id=group_id,
        group_name=group_name,
        group_format=group_format,
        entries=entries,
        network_keys=network_keys,
        auth_refs=auth_refs,
        environment_hint=environment_hint,
    )
    group_text = "\n".join(f"{entry['key']}={entry['value']}" for entry in entries)
    synthesized_endpoint, synthesized_protocol = _structured_synthesized_endpoint(entries, group_text)
    if synthesized_endpoint:
        line = int(network_entries[0].get("line") or base_line) if network_entries else base_line
        synthetic_extra = {**common_extra, "usage_evidence": list(common_extra["usage_evidence"]) + ["synthesized_from_structured_config"]}
        if synthesized_protocol in {"http", "websocket"}:
            _append_finding(
                findings["urls"],
                seen["urls"],
                kind="url",
                value=synthesized_endpoint,
                source=source,
                path=path,
                line=line,
                confidence="high",
                note="Synthesized from split structured config fields",
                extra=synthetic_extra,
            )
        _append_structured_domain_from_url(
            url=synthesized_endpoint,
            source=source,
            path=path,
            line=line,
            findings=findings,
            seen=seen,
            extra=synthetic_extra,
        )
        _append_endpoint_finding(
            findings["endpoints"],
            seen["endpoints"],
            value=synthesized_endpoint,
            source=source,
            path=path,
            line=line,
            confidence="high",
            endpoint_shape="uri",
            note="Synthesized from split structured config fields",
            extra={**synthetic_extra, "protocol_hint": synthesized_protocol},
        )

    for entry in network_entries:
        key = str(entry.get("key") or "")
        value = str(entry.get("value") or "")
        line = int(entry.get("line") or base_line)
        entry_extra = {**common_extra, "usage_evidence": list(common_extra["usage_evidence"]) + [f"config_key:{_structured_key_name(key)}"]}
        for url in _entry_values_for_urls(value):
            _append_finding(
                findings["urls"],
                seen["urls"],
                kind="url",
                value=url,
                source=source,
                path=path,
                line=line,
                confidence="high",
                extra=entry_extra,
            )
            _append_structured_domain_from_url(
                url=url,
                source=source,
                path=path,
                line=line,
                findings=findings,
                seen=seen,
                extra=entry_extra,
            )
            parsed = urlparse(url)
            if parsed.scheme.lower() in NETWORK_URL_SCHEMES and parsed.netloc:
                _append_endpoint_finding(
                    findings["endpoints"],
                    seen["endpoints"],
                    value=url,
                    source=source,
                    path=path,
                    line=line,
                    confidence="high",
                    endpoint_shape="absolute_url",
                    note="Structured operational config endpoint",
                    extra=entry_extra,
                )
        host = _entry_host_value(value)
        if host:
            _append_finding(
                findings["domains"],
                seen["domains"],
                kind="domain",
                value=host,
                source=source,
                path=path,
                line=line,
                confidence="high",
                extra=entry_extra,
            )
            protocol_hint = "mqtt" if any(token in _structured_key_name(key) for token in ("mqtt", "broker", "mq_url")) else "unknown"
            _append_endpoint_finding(
                findings["endpoints"],
                seen["endpoints"],
                value=host,
                source=source,
                path=path,
                line=line,
                confidence="medium",
                endpoint_shape="host_template",
                note="Structured operational host",
                extra={**entry_extra, "protocol_hint": protocol_hint},
            )
        for topic_match in MQTT_TOPIC_PATTERN.finditer(value):
            topic = str(topic_match.group(0) or "").strip()
            if _is_interesting_mqtt_topic(topic, group_text):
                _append_endpoint_finding(
                    findings["endpoints"],
                    seen["endpoints"],
                    value=topic,
                    source=source,
                    path=path,
                    line=line,
                    confidence="high",
                    endpoint_shape="topic",
                    note="Structured MQTT topic",
                    extra={**entry_extra, "protocol_hint": "mqtt"},
                )
        if value.startswith("/") and _evaluate_relative_endpoint_candidate(value, group_text)[0]:
            _append_endpoint_finding(
                findings["endpoints"],
                seen["endpoints"],
                value=value,
                source=source,
                path=path,
                line=line,
                confidence="high",
                endpoint_shape="relative_path",
                note="Structured relative endpoint",
                extra={**entry_extra, "protocol_hint": "http"},
            )

    for entry in auth_entries:
        key = str(entry.get("key") or "")
        value = str(entry.get("value") or "")
        line = int(entry.get("line") or base_line)
        secret_extra = {
            **common_extra,
            "usage_evidence": list(common_extra["usage_evidence"]) + [f"auth_config_key:{_structured_key_name(key)}"],
            "sensitivity": "auth_material",
            "verified": "static_evidence",
        }
        candidate = _candidate_secret_finding_from_sensitive_file(
            value,
            source=source,
            path=path,
            line=line,
            note="Sensitive authentication material referenced by structured config",
        )
        if candidate:
            _append_finding(
                findings["candidate_secrets"],
                seen["candidate_secrets"],
                kind=str(candidate["kind"]),
                value=str(candidate["value"]),
                source=source,
                path=path,
                line=line,
                confidence=str(candidate.get("confidence") or "high"),
                note=str(candidate.get("note") or ""),
                extra=secret_extra,
            )
            continue
        if _should_promote_inline_secret(key, value):
            secret_kind = _inline_secret_kind_for_key(key, value)
            _append_finding(
                findings["candidate_secrets"],
                seen["candidate_secrets"],
                kind=secret_kind,
                value=value,
                source=source,
                path=path,
                line=line,
                confidence="high",
                note="Inline authentication material detected in structured config",
                extra={
                    **secret_extra,
                    "sensitivity": "public" if secret_kind == "certificate" else "auth_material",
                },
            )


def _scan_structured_config_contexts(
    text: str,
    *,
    source: str,
    path: Path,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
) -> None:
    normalized_text = _normalize_static_scan_text(text)
    for array_match in STRUCTURED_XML_ARRAY_PATTERN.finditer(normalized_text):
        group_name = str(array_match.group("name") or "xml_array")
        body = str(array_match.group("body") or "")
        for object_match in STRUCTURED_JSON_OBJECT_PATTERN.finditer(body):
            entries = [
                {"key": key, "value": value, "line": _line_for_offset(normalized_text, array_match.start() + object_match.start())}
                for key, value in _parse_json_object_entries(object_match.group(0))
            ]
            _process_structured_config_group(
                entries,
                source=source,
                path=path,
                findings=findings,
                seen=seen,
                group_name=group_name,
                group_format="xml_json_array",
                base_line=_line_for_offset(normalized_text, array_match.start() + object_match.start()),
            )
        item_entries: list[dict[str, Any]] = []
        for item_match in STRUCTURED_XML_ITEM_PATTERN.finditer(body):
            raw_value = _strip_structured_value(str(item_match.group("value") or ""))
            key_match = STRUCTURED_CONFIG_KEY_VALUE_PATTERN.match(raw_value)
            if key_match:
                item_entries.append(
                    {
                        "key": key_match.group("key"),
                        "value": key_match.group("value"),
                        "line": _line_for_offset(normalized_text, array_match.start() + item_match.start()),
                    }
                )
        if item_entries:
            _process_structured_config_group(
                item_entries,
                source=source,
                path=path,
                findings=findings,
                seen=seen,
                group_name=group_name,
                group_format="xml_array",
                base_line=_line_for_offset(normalized_text, array_match.start()),
            )

    for object_match in STRUCTURED_JSON_OBJECT_PATTERN.finditer(normalized_text):
        entries = [
            {"key": key, "value": value, "line": _line_for_offset(normalized_text, object_match.start())}
            for key, value in _parse_json_object_entries(object_match.group(0))
        ]
        _process_structured_config_group(
            entries,
            source=source,
            path=path,
            findings=findings,
            seen=seen,
            group_name="json_object",
            group_format="json",
            base_line=_line_for_offset(normalized_text, object_match.start()),
        )

    xml_entries: list[dict[str, Any]] = []
    for match in STRUCTURED_XML_STRING_PATTERN.finditer(normalized_text):
        xml_entries.append(
            {
                "key": str(match.group("key") or ""),
                "value": _strip_structured_value(str(match.group("value") or "")),
                "line": _line_for_offset(normalized_text, match.start()),
            }
        )
    if xml_entries:
        for block_index, block in enumerate(_structured_entry_blocks(xml_entries), start=1):
            _process_structured_config_group(
                block,
                source=source,
                path=path,
                findings=findings,
                seen=seen,
                group_name=f"xml_strings:{block_index}",
                group_format="xml",
                base_line=int(block[0].get("line") or 1),
            )

    property_entries: list[dict[str, Any]] = []
    for line_number, line in enumerate(normalized_text.splitlines(), start=1):
        match = STRUCTURED_CONFIG_KEY_VALUE_PATTERN.match(line)
        if not match:
            continue
        property_entries.append({"key": match.group("key"), "value": match.group("value"), "line": line_number})
    if property_entries:
        for block_index, block in enumerate(_structured_entry_blocks(property_entries[:240]), start=1):
            _process_structured_config_group(
                block,
                source=source,
                path=path,
                findings=findings,
                seen=seen,
                group_name=f"key_value_config:{block_index}",
                group_format="properties",
                base_line=int(block[0].get("line") or 1),
            )


def _scan_relative_and_topic_endpoints(
    text: str,
    *,
    source: str,
    path: Path,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
    note: str | None = None,
) -> None:
    for match in RELATIVE_ENDPOINT_PATTERN.finditer(text):
        endpoint_value = str(match.group(1) or "").strip()
        line = _line_for_offset(text, match.start())
        window_text = _candidate_context_window(text, match.start(), match.end())
        should_keep, path_classification, rejection_reason = _evaluate_relative_endpoint_candidate(endpoint_value, window_text)
        if not should_keep:
            _append_endpoint_rejection(
                findings.get("endpoint_rejected_candidates"),
                seen.get("endpoint_rejected_candidates"),
                value=endpoint_value,
                path=path,
                line=line,
                rejection_reason=rejection_reason,
                path_classification=path_classification,
            )
            continue
        _append_endpoint_finding(
            findings["endpoints"],
            seen["endpoints"],
            value=endpoint_value,
            source=source,
            path=path,
            line=line,
            confidence="medium",
            endpoint_shape="relative_path",
            note=note,
        )
    for match in MQTT_TOPIC_PATTERN.finditer(text):
        topic = str(match.group(0) or "").strip()
        line = _line_for_offset(text, match.start())
        window_text = _candidate_line_window(text, match.start(), match.end())
        path_classification = _classify_slash_candidate(topic, window_text)
        if path_classification != "mqtt_topic":
            rejection_reason = (
                path_classification
                if path_classification in {"symbol_blob", "code_namespace_path", "documentation_reference", "weak_mqtt_topic"}
                else "not_mqtt_topic"
            )
            _append_endpoint_rejection(
                findings.get("endpoint_rejected_candidates"),
                seen.get("endpoint_rejected_candidates"),
                value=topic,
                path=path,
                line=line,
                rejection_reason=rejection_reason,
                path_classification=path_classification,
            )
            continue
        _append_endpoint_finding(
            findings["endpoints"],
            seen["endpoints"],
            value=topic,
            source=source,
            path=path,
            line=line,
            confidence="medium",
            endpoint_shape="topic",
            note=note,
        )


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for byte in data if 32 <= byte <= 126 or byte in (9, 10, 13))
    return printable / len(data)


def _decode_candidate(candidate: str) -> list[tuple[str, str]]:
    decoded_results: list[tuple[str, str]] = []
    variants = [candidate]
    if "-" in candidate or "_" in candidate:
        variants.append(candidate.replace("-", "+").replace("_", "/"))

    for variant in variants:
        padded = variant + ("=" * (-len(variant) % 4))
        try:
            decoded = base64.b64decode(padded, validate=False)
        except (binascii.Error, ValueError):
            decoded = b""
        if decoded and _printable_ratio(decoded) >= 0.9:
            try:
                text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                text = decoded.decode("latin-1", errors="ignore")
            if any(keyword in text.lower() for keyword in DECODED_KEYWORDS):
                decoded_results.append(("base64", text))

    if len(candidate) % 2 == 0:
        try:
            decoded = binascii.unhexlify(candidate)
        except (binascii.Error, ValueError):
            decoded = b""
        if decoded and _printable_ratio(decoded) >= 0.9:
            try:
                text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                text = decoded.decode("latin-1", errors="ignore")
            if any(keyword in text.lower() for keyword in DECODED_KEYWORDS):
                decoded_results.append(("hex", text))

    deduped: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in decoded_results:
        if item in seen:
            continue
        seen.add(item)
        deduped.append(item)
    return deduped


def _scan_decoded_text(
    decoded_text: str,
    *,
    source_prefix: str,
    path: Path,
    line: int,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
) -> None:
    decoded_text = _normalize_static_scan_text(decoded_text)
    _scan_structured_config_contexts(
        decoded_text,
        source=source_prefix,
        path=path,
        findings=findings,
        seen=seen,
    )
    for match in URL_PATTERN.finditer(decoded_text):
        url = _normalize_url(match.group(0))
        _append_finding(
            findings["urls"],
            seen["urls"],
            kind="url",
            value=url,
            source=source_prefix,
            path=path,
            line=line,
            confidence="medium",
            note="decoded from embedded string",
        )
        host = _extract_host(url)
        if host and host not in NOISE_DOMAINS and _is_likely_domain(host):
            _append_finding(
                findings["domains"],
                seen["domains"],
                kind="domain",
                value=host,
                source=source_prefix,
                path=path,
                line=line,
                confidence=_domain_confidence(host),
            )
        if _is_interesting_api_endpoint(url):
            _append_finding(
                findings["api_endpoints"],
                seen["api_endpoints"],
                kind="api_endpoint",
                value=url,
                source=source_prefix,
                path=path,
                line=line,
                confidence="medium",
                note="decoded from embedded string",
            )
            _append_endpoint_finding(
                findings["endpoints"],
                seen["endpoints"],
                value=url,
                source=source_prefix,
                path=path,
                line=line,
                confidence="medium",
                endpoint_shape="absolute_url",
                note="decoded from embedded string",
            )

    _scan_relative_and_topic_endpoints(
        decoded_text,
        source=source_prefix,
        path=path,
        findings=findings,
        seen=seen,
        note="decoded from embedded string",
    )

    for secret_name, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(decoded_text):
            value = _normalize_url(match.group(0))
            if not _should_keep_secret_candidate(secret_name, value):
                continue
            _append_finding(
                findings["candidate_secrets"],
                seen["candidate_secrets"],
                kind=secret_name,
                value=value,
                source=source_prefix,
                path=path,
                line=line,
                confidence="medium" if secret_name != "sentry_dsn" else "low",
                note="decoded from embedded string",
            )
    _scan_private_key_blocks(
        decoded_text,
        source=source_prefix,
        path=path,
        findings=findings,
        seen=seen,
        note="decoded from embedded string",
    )
    _scan_sensitive_file_references(
        decoded_text,
        source=source_prefix,
        path=path,
        findings=findings,
        seen=seen,
        note="decoded sensitive file reference",
    )


def _scan_private_key_blocks(
    text: str,
    *,
    source: str,
    path: Path,
    findings: dict[str, list[dict[str, Any]]],
    seen: dict[str, set[tuple[str, str]]],
    note: str | None = None,
) -> None:
    for match in PEM_PRIVATE_KEY_BLOCK_PATTERN.finditer(text):
        block = match.group(0)
        label = str(match.group("label")).strip()
        digest = hashlib.sha256(block.encode("utf-8", errors="ignore")).hexdigest()[:16]
        block_id = f"{label.lower().replace(' ', '_')}:sha256:{digest}"
        _append_finding(
            findings["candidate_secrets"],
            seen["candidate_secrets"],
            kind="pem_private_key",
            value=block_id,
            source=source,
            path=path,
            line=_line_for_offset(text, match.start()),
            confidence="high",
            note=note or f"PEM private key block detected ({label})",
        )


def _merge_endpoint_rejected_findings(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str, str]] = set()
    for group in groups:
        for item in group:
            if not isinstance(item, dict):
                continue
            key = (
                str(item.get("value") or ""),
                str(item.get("source_path") or ""),
                int(item.get("line") or 1),
                str(item.get("rejection_reason") or ""),
                str(item.get("path_classification") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(
                {
                    "value": key[0],
                    "source_path": key[1],
                    "line": key[2],
                    "rejection_reason": key[3],
                    "path_classification": key[4],
                }
            )
    merged.sort(key=lambda item: (str(item.get("source_path") or ""), int(item.get("line") or 1), str(item.get("value") or "")))
    return merged


def _extract_regex_findings(roots: list[Path]) -> dict[str, Any]:
    findings: dict[str, list[dict[str, Any]]] = {
        "domains": [],
        "urls": [],
        "repo_urls": [],
        "endpoints": [],
        "api_endpoints": [],
        "endpoint_rejected_candidates": [],
        "candidate_secrets": [],
        "decoded_hits": [],
    }
    seen = {key: set() for key in findings}
    decoded_seen: set[tuple[str, str, str]] = set()

    for path in _iter_text_files(roots):
        try:
            text = _load_text(path)
        except Exception:
            continue
        text = _normalize_static_scan_text(text)
        _scan_structured_config_contexts(
            text,
            source="regex_static",
            path=path,
            findings=findings,
            seen=seen,
        )

        for match in URL_PATTERN.finditer(text):
            url = _normalize_url(match.group(0))
            line = _line_for_offset(text, match.start())
            _append_finding(
                findings["urls"],
                seen["urls"],
                kind="url",
                value=url,
                source="regex_static",
                path=path,
                line=line,
                confidence="high" if "turnosaloha.com" in url else "medium",
            )
            host = _extract_host(url)
            if host and host not in NOISE_DOMAINS and _is_likely_domain(host):
                _append_finding(
                    findings["domains"],
                    seen["domains"],
                    kind="domain",
                    value=host,
                    source="regex_static",
                    path=path,
                    line=line,
                    confidence=_domain_confidence(host),
                )
            if REPO_URL_PATTERN.fullmatch(url):
                repo_url = _normalize_repo_url(url)
                _append_finding(
                    findings["repo_urls"],
                    seen["repo_urls"],
                    kind="repo_url",
                    value=repo_url,
                    source="regex_static",
                    path=path,
                    line=line,
                    confidence="medium",
                )
            if _is_interesting_api_endpoint(url):
                _append_finding(
                    findings["api_endpoints"],
                    seen["api_endpoints"],
                    kind="api_endpoint",
                    value=url,
                    source="regex_static",
                    path=path,
                    line=line,
                    confidence="high" if "turnosaloha.com" in url else "medium",
                )
                _append_endpoint_finding(
                    findings["endpoints"],
                    seen["endpoints"],
                    value=url,
                    source="regex_static",
                    path=path,
                    line=line,
                    confidence="high" if "turnosaloha.com" in url else "medium",
                    endpoint_shape="absolute_url",
                )

        for match in DOMAIN_PATTERN.finditer(text):
            domain = _normalize_domain(match.group(0))
            if domain in NOISE_DOMAINS or not _is_likely_domain(domain):
                continue
            _append_finding(
                findings["domains"],
                seen["domains"],
                kind="domain",
                value=domain,
                source="regex_static",
                path=path,
                line=_line_for_offset(text, match.start()),
                confidence=_domain_confidence(domain),
            )

        for secret_name, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(text):
                value = _normalize_url(match.group(0))
                if not _should_keep_secret_candidate(secret_name, value):
                    continue
                _append_finding(
                    findings["candidate_secrets"],
                    seen["candidate_secrets"],
                    kind=secret_name,
                    value=value,
                    source="regex_static",
                    path=path,
                    line=_line_for_offset(text, match.start()),
                    confidence="medium" if secret_name != "sentry_dsn" else "low",
                )
        _scan_private_key_blocks(
            text,
            source="regex_static",
            path=path,
            findings=findings,
            seen=seen,
        )
        _scan_sensitive_file_references(
            text,
            source="regex_static",
            path=path,
            findings=findings,
            seen=seen,
        )

        decode_candidates = list(BASE64_CANDIDATE_PATTERN.finditer(text)) + list(
            HEX_CANDIDATE_PATTERN.finditer(text)
        )
        for match in decode_candidates[:200]:
            raw = match.group(0)
            for decoder, decoded_text in _decode_candidate(raw):
                decoded_key = (decoder, raw[:80], decoded_text[:160])
                if decoded_key in decoded_seen:
                    continue
                decoded_seen.add(decoded_key)
                findings["decoded_hits"].append(
                    {
                        "decoder": decoder,
                        "raw": raw[:120],
                        "decoded_preview": decoded_text[:240],
                        "location": {
                            "path": str(path),
                            "line": _line_for_offset(text, match.start()),
                        },
                    }
                )
                _scan_decoded_text(
                    decoded_text,
                    source_prefix=f"decoded_{decoder}",
                    path=path,
                    line=_line_for_offset(text, match.start()),
                    findings=findings,
                    seen=seen,
                )
                if len(findings["decoded_hits"]) >= FINDINGS_PER_KIND_LIMIT:
                    break
            if len(findings["decoded_hits"]) >= FINDINGS_PER_KIND_LIMIT:
                break
        _scan_relative_and_topic_endpoints(
            text,
            source="regex_static",
            path=path,
            findings=findings,
            seen=seen,
        )

    return findings


def _extract_text_blob_findings(
    text: str,
    *,
    source: str,
    path: Path,
    include_ips: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    findings: dict[str, list[dict[str, Any]]] = {
        "domains": [],
        "urls": [],
        "repo_urls": [],
        "endpoints": [],
        "api_endpoints": [],
        "endpoint_rejected_candidates": [],
        "candidate_secrets": [],
        "decoded_hits": [],
    }
    if include_ips:
        findings["ips"] = []
    seen = {key: set() for key in findings if key != "decoded_hits"}
    decoded_seen: set[tuple[str, str, str]] = set()
    text = _normalize_static_scan_text(text)
    _scan_structured_config_contexts(
        text,
        source=source,
        path=path,
        findings=findings,
        seen=seen,
    )

    for match in URL_PATTERN.finditer(text):
        url = _normalize_url(match.group(0))
        line = _line_for_offset(text, match.start())
        _append_finding(
            findings["urls"],
            seen["urls"],
            kind="url",
            value=url,
            source=source,
            path=path,
            line=line,
            confidence="medium",
        )
        host = _extract_host(url)
        if host and _is_ip_literal(host) and include_ips:
            _append_finding(
                findings["ips"],
                seen["ips"],
                kind="ip",
                value=host,
                source=source,
                path=path,
                line=line,
                confidence="medium",
            )
        elif host and host not in NOISE_DOMAINS and _is_likely_domain(host):
            _append_finding(
                findings["domains"],
                seen["domains"],
                kind="domain",
                value=host,
                source=source,
                path=path,
                line=line,
                confidence=_domain_confidence(host),
            )
        if REPO_URL_PATTERN.fullmatch(url):
            _append_finding(
                findings["repo_urls"],
                seen["repo_urls"],
                kind="repo_url",
                value=_normalize_repo_url(url),
                source=source,
                path=path,
                line=line,
                confidence="medium",
            )
        if _is_interesting_api_endpoint(url):
            _append_finding(
                findings["api_endpoints"],
                seen["api_endpoints"],
                kind="api_endpoint",
                value=url,
                source=source,
                path=path,
                line=line,
                confidence="medium",
            )
            _append_endpoint_finding(
                findings["endpoints"],
                seen["endpoints"],
                value=url,
                source=source,
                path=path,
                line=line,
                confidence="medium",
                endpoint_shape="absolute_url",
            )

    for match in DOMAIN_PATTERN.finditer(text):
        domain = _normalize_domain(match.group(0))
        if domain in NOISE_DOMAINS or not _is_likely_domain(domain):
            continue
        _append_finding(
            findings["domains"],
            seen["domains"],
            kind="domain",
            value=domain,
            source=source,
            path=path,
            line=_line_for_offset(text, match.start()),
            confidence=_domain_confidence(domain),
        )

    if include_ips:
        for match in IP_PATTERN.finditer(text):
            value = match.group(0)
            _append_finding(
                findings["ips"],
                seen["ips"],
                kind="ip",
                value=value,
                source=source,
                path=path,
                line=_line_for_offset(text, match.start()),
                confidence="medium",
                extra={"classification": _classify_ip_value(value)},
            )

    for secret_name, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            value = _normalize_url(match.group(0))
            if not _should_keep_secret_candidate(secret_name, value):
                continue
            _append_finding(
                findings["candidate_secrets"],
                seen["candidate_secrets"],
                kind=secret_name,
                value=value,
                source=source,
                path=path,
                line=_line_for_offset(text, match.start()),
                confidence="medium" if secret_name != "sentry_dsn" else "low",
            )
    _scan_private_key_blocks(
        text,
        source=source,
        path=path,
        findings=findings,
        seen=seen,
    )
    _scan_sensitive_file_references(
        text,
        source=source,
        path=path,
        findings=findings,
        seen=seen,
    )

    decode_candidates = list(BASE64_CANDIDATE_PATTERN.finditer(text)) + list(
        HEX_CANDIDATE_PATTERN.finditer(text)
    )
    for match in decode_candidates[:200]:
        raw = match.group(0)
        for decoder, decoded_text in _decode_candidate(raw):
            decoded_key = (decoder, raw[:80], decoded_text[:160])
            if decoded_key in decoded_seen:
                continue
            decoded_seen.add(decoded_key)
            findings["decoded_hits"].append(
                {
                    "decoder": decoder,
                    "raw": raw[:120],
                    "decoded_preview": decoded_text[:240],
                    "location": {
                        "path": str(path),
                        "line": _line_for_offset(text, match.start()),
                    },
                }
            )
            _scan_decoded_text(
                decoded_text,
                source_prefix=f"decoded_{decoder}",
                path=path,
                line=_line_for_offset(text, match.start()),
                findings=findings,
                seen=seen,
            )
            if include_ips:
                for ip_match in IP_PATTERN.finditer(decoded_text):
                    _append_finding(
                        findings["ips"],
                        seen["ips"],
                        kind="ip",
                        value=ip_match.group(0),
                        source=f"decoded_{decoder}",
                        path=path,
                        line=_line_for_offset(text, match.start()),
                        confidence="medium",
                        note="decoded from embedded string",
                        extra={"classification": _classify_ip_value(ip_match.group(0))},
                    )
            if len(findings["decoded_hits"]) >= FINDINGS_PER_KIND_LIMIT:
                break
        if len(findings["decoded_hits"]) >= FINDINGS_PER_KIND_LIMIT:
            break

    _scan_relative_and_topic_endpoints(
        text,
        source=source,
        path=path,
        findings=findings,
        seen=seen,
    )

    return findings


def _extract_text_tree_findings(
    roots: list[Path],
    *,
    source: str,
    include_ips: bool = False,
    allow_extensionless: bool = False,
    extra_extensions: set[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    per_file: list[dict[str, list[dict[str, Any]]]] = []
    decoded_hits: list[dict[str, Any]] = []
    decoded_seen: set[tuple[str, str, str, int]] = set()

    for path in _iter_text_files(
        roots,
        allow_extensionless=allow_extensionless,
        extra_extensions=extra_extensions,
    ):
        try:
            text = _load_text(path)
        except Exception:
            continue
        result = _extract_text_blob_findings(
            text,
            source=source,
            path=path,
            include_ips=include_ips,
        )
        per_file.append(result)
        for item in result["decoded_hits"]:
            location = item.get("location", {})
            key = (
                str(item.get("decoder", "")),
                str(item.get("raw", "")),
                str(location.get("path", "")),
                int(location.get("line") or 1),
            )
            if key in decoded_seen:
                continue
            decoded_seen.add(key)
            decoded_hits.append(item)
            if len(decoded_hits) >= FINDINGS_PER_KIND_LIMIT:
                break
        if len(decoded_hits) >= FINDINGS_PER_KIND_LIMIT:
            break

    findings: dict[str, list[dict[str, Any]]] = {
        "domains": _filter_noise_value_findings(
            _merge_value_findings(*[item["domains"] for item in per_file])
        ),
        "urls": _filter_noise_value_findings(
            _merge_value_findings(*[item["urls"] for item in per_file])
        ),
        "repo_urls": _merge_value_findings(*[item["repo_urls"] for item in per_file]),
        "endpoints": _filter_noise_value_findings(
            _merge_value_findings(*[item["endpoints"] for item in per_file])
        ),
        "api_endpoints": _filter_noise_value_findings(
            _merge_value_findings(*[item["api_endpoints"] for item in per_file])
        ),
        "endpoint_rejected_candidates": _merge_endpoint_rejected_findings(
            *[item.get("endpoint_rejected_candidates", []) for item in per_file]
        ),
        "candidate_secrets": _merge_candidate_secret_findings(
            *[item["candidate_secrets"] for item in per_file]
        ),
        "decoded_hits": decoded_hits,
    }
    if include_ips:
        findings["ips"] = _merge_value_findings(*[item.get("ips", []) for item in per_file])
    return findings


def _run_trufflehog_scan(scan_roots: list[Path], output_path: Path, include_paths_file: Path) -> dict[str, Any]:
    command = [
        "trufflehog",
        "filesystem",
        "--json",
        "--no-verification",
        "--no-update",
        "--results=unverified",
        "--filter-unverified",
        "--force-skip-binaries",
        "--force-skip-archives",
        "--include-paths",
        str(include_paths_file),
        *[str(root) for root in scan_roots if root.exists()],
    ]
    result = _run_full(command, timeout=1800)
    output_path.write_text(result.get("stdout", ""), encoding="utf-8")
    return {
        "command": command,
        "ok": result["ok"],
        "exit_code": result["exit_code"],
        "stdout": _truncate(result.get("stdout", "")),
        "stderr": _truncate(result.get("stderr", "")),
    }


def _extract_trufflehog_findings(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        detector = str(entry.get("DetectorName") or entry.get("DetectorType") or "unknown").lower()
        raw = str(entry.get("Raw") or "").strip()
        if not raw:
            continue
        source_path = (
            entry.get("SourceMetadata", {})
            .get("Data", {})
            .get("Filesystem", {})
            .get("file")
        )
        line = entry.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("line")
        key = (detector, raw)
        if key in seen or len(findings) >= TRUFFLEHOG_RESULTS_LIMIT:
            continue
        seen.add(key)
        item: dict[str, Any] = {
            "kind": detector,
            "value": raw,
            "source": "trufflehog",
            "confidence": "medium",
            "verified": "format_only",
        }
        if source_path:
            item["location"] = {
                "path": source_path,
                "line": int(line or 1),
            }
        findings.append(item)
    return findings


def _should_keep_gitleaks_entry(rule_id: str, secret: str) -> bool:
    if rule_id != "generic-api-key":
        return True
    return any(pattern.search(secret) for pattern in SECRET_PATTERNS.values())


def _run_gitleaks_scan(scan_targets: list[Path], output_path: Path, config_path: Path) -> dict[str, Any]:
    combined_entries: list[dict[str, Any]] = []
    runs: list[dict[str, Any]] = []
    targets = [target for target in scan_targets if target.exists()]
    if not targets:
        output_path.write_text("[]\n", encoding="utf-8")
        return {
            "command": [],
            "ok": True,
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "runs": [],
        }

    for index, target in enumerate(targets):
        target_report = output_path.parent / f"gitleaks-{index}.json"
        command = [
            "gitleaks",
            "dir",
            str(target),
            "--no-banner",
            "--exit-code",
            "0",
            "--log-level",
            "warn",
            "--redact=0",
            "--max-archive-depth",
            "2",
            "--max-decode-depth",
            "3",
            "--report-format",
            "json",
            "--report-path",
            str(target_report),
            "--config",
            str(config_path),
        ]
        result = _run(command, timeout=1800)
        runs.append(
            {
                "target": str(target),
                "report_path": str(target_report),
                **result,
            }
        )
        parsed = _safe_json_load(target_report)
        if isinstance(parsed, list):
            combined_entries.extend(item for item in parsed if isinstance(item, dict))

    output_path.write_text(json.dumps(combined_entries, indent=2, ensure_ascii=True), encoding="utf-8")
    ok = all(run["ok"] for run in runs)
    first_failed = next((run for run in runs if not run["ok"]), None)
    return {
        "command": first_failed["command"] if first_failed else runs[0]["command"],
        "ok": ok,
        "exit_code": first_failed["exit_code"] if first_failed else 0,
        "stdout": _truncate("\n".join(run.get("stdout", "") for run in runs if run.get("stdout"))),
        "stderr": _truncate("\n".join(run.get("stderr", "") for run in runs if run.get("stderr"))),
        "runs": runs,
    }


def _extract_gitleaks_findings(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        rule_id = str(entry.get("RuleID") or "gitleaks-unknown").strip().lower()
        secret = str(entry.get("Secret") or entry.get("Match") or "").strip()
        if not secret:
            continue
        if not _should_keep_gitleaks_entry(rule_id, secret):
            continue
        key = (rule_id, secret)
        if key in seen or len(findings) >= GITLEAKS_RESULTS_LIMIT:
            continue
        seen.add(key)
        item: dict[str, Any] = {
            "kind": rule_id,
            "value": secret,
            "source": "gitleaks",
            "confidence": "low" if rule_id == "sentry-dsn" else "medium",
            "verified": "format_only",
        }
        file_path = entry.get("File") or entry.get("SymlinkFile")
        if file_path:
            item["location"] = {
                "path": str(file_path),
                "line": int(entry.get("StartLine") or 1),
            }
        if entry.get("Description"):
            item["note"] = str(entry["Description"])
        if entry.get("Fingerprint"):
            item["fingerprint"] = str(entry["Fingerprint"])
        findings.append(item)
    return findings


def _merge_candidate_secret_findings(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    source_priority = {
        "trufflehog": 0,
        "gitleaks": 1,
        "regex_static": 2,
        "specialized_parser": 2,
        "secret_scan_text": 2,
        "secret_scan_binary": 2,
        "secret_scan_fallback": 3,
        "apkleaks": 3,
    }
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    items: list[dict[str, Any]] = []
    for group in groups:
        items.extend(group)
    items.sort(
        key=lambda item: (
            source_priority.get(
                str(item.get("source", "")),
                source_priority.get(str(item.get("source", "")).split("_", 1)[0], 4),
            ),
            _finding_priority(item),
        )
    )
    for item in items:
        location = item.get("location", {}) if isinstance(item.get("location"), dict) else {}
        canonical_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or item.get("line") or 1)
        key = (
            str(item.get("kind", "")),
            str(item.get("value", "")),
            canonical_path,
            str(line),
        )
        if key not in merged:
            merged[key] = dict(item)
            merged[key]["sources"] = [str(item.get("source", "unknown"))]
            merged[key]["layers"] = list(item.get("layers") or [])
            continue
        existing = merged[key]
        sources = existing.setdefault("sources", [str(existing.get("source", "unknown"))])
        source = str(item.get("source", "unknown"))
        if source not in sources:
            sources.append(source)
        layers = existing.setdefault("layers", list(existing.get("layers") or []))
        for layer in item.get("layers") or []:
            if layer not in layers:
                layers.append(layer)
        _merge_finding_metadata(existing, item)
    return sorted(merged.values(), key=_finding_priority)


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


def _extract_vulnerability_derived_secrets(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    secret_rule_ids = {"android.hardcoded_password_or_token", "android.hardcoded_crypto_key"}

    for vulnerability in vulnerabilities:
        rule_id = str(vulnerability.get("rule_id") or "")
        if rule_id not in secret_rule_ids:
            continue
        for evidence in vulnerability.get("evidence", []):
            path = Path(str(evidence.get("path") or ""))
            if not path.exists() or not path.is_file():
                continue
            line = int(evidence.get("line") or 1)
            snippet, base_line = _read_text_near_line(path, line, radius=10)
            if not snippet:
                continue

            patterns: list[tuple[str, re.Pattern[str]]]
            if rule_id == "android.hardcoded_crypto_key":
                patterns = [
                    ("hardcoded_crypto_key", INLINE_SECRETKEYSPEC_PATTERN),
                    ("hardcoded_crypto_key", INLINE_IVSPEC_PATTERN),
                    ("hardcoded_crypto_key", CRYPTO_KEY_ASSIGNMENT_PATTERN),
                    ("hardcoded_crypto_key", SMALI_CONST_STRING_PATTERN),
                ]
            else:
                patterns = [
                    ("embedded_credential", EMBEDDED_CREDENTIAL_URL_PATTERN),
                    ("embedded_credential", QUOTED_SECRET_ASSIGNMENT_PATTERN),
                ]

            for kind, pattern in patterns:
                for match in pattern.finditer(snippet):
                    value = match.groupdict().get("value") or match.group(0)
                    normalized = str(value).strip()
                    if len(normalized) < 4:
                        continue
                    match_line = base_line + _line_for_offset(snippet, match.start()) - 1
                    key = (kind, normalized, str(path), match_line)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        {
                            "kind": kind,
                            "value": normalized,
                            "source": "android_vuln_rules_v1",
                            "confidence": "high" if rule_id == "android.hardcoded_crypto_key" else "medium",
                            "verified": "static_evidence",
                            "location": {
                                "path": str(path),
                                "line": match_line,
                            },
                            "note": str(vulnerability.get("title") or rule_id),
                        }
                    )
    return findings


def _iter_nested_values(node: Any, path: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], Any]]:
    items: list[tuple[tuple[str, ...], Any]] = []
    if isinstance(node, dict):
        items.append((path, node))
        for key, value in node.items():
            items.extend(_iter_nested_values(value, path + (str(key),)))
    elif isinstance(node, list):
        items.append((path, node))
        for index, value in enumerate(node):
            items.extend(_iter_nested_values(value, path + (str(index),)))
    else:
        items.append((path, node))
    return items


def _normalize_mobsf_severity(value: str | None, default: str = "medium") -> str:
    candidate = str(value or "").strip().lower()
    if candidate in {"info", "warning", "warn"}:
        return "low"
    if candidate in {"critical", "high"}:
        return "high"
    if candidate in {"medium", "moderate"}:
        return "medium"
    if candidate in {"low", "secure"}:
        return "low"
    return default


def _extract_mobsf_text_findings(
    report_json: dict[str, Any],
    *,
    source: str = "mobsf",
) -> dict[str, list[dict[str, Any]]]:
    findings: dict[str, list[dict[str, Any]]] = {
        "domains": [],
        "urls": [],
        "repo_urls": [],
        "endpoints": [],
        "api_endpoints": [],
        "candidate_secrets": [],
    }
    seen = {key: set() for key in findings}
    for path_parts, node in _iter_nested_values(report_json):
        if not isinstance(node, str):
            continue
        text = node
        pseudo_path = Path("MobSF") / "/".join(path_parts[:-1] or ("report_json",))
        for match in URL_PATTERN.finditer(text):
            url = _normalize_url(match.group(0))
            line = _line_for_offset(text, match.start())
            _append_finding(
                findings["urls"],
                seen["urls"],
                kind="url",
                value=url,
                source=source,
                path=pseudo_path,
                line=line,
                confidence="high" if "turnosaloha.com" in url else "medium",
            )
            host = _extract_host(url)
            if host and host not in NOISE_DOMAINS and _is_likely_domain(host):
                _append_finding(
                    findings["domains"],
                    seen["domains"],
                    kind="domain",
                    value=host,
                    source=source,
                    path=pseudo_path,
                    line=line,
                    confidence=_domain_confidence(host),
                )
            if REPO_URL_PATTERN.fullmatch(url):
                _append_finding(
                    findings["repo_urls"],
                    seen["repo_urls"],
                    kind="repo_url",
                    value=_normalize_repo_url(url),
                    source=source,
                    path=pseudo_path,
                    line=line,
                    confidence="medium",
                )
            if _is_interesting_api_endpoint(url):
                _append_finding(
                    findings["api_endpoints"],
                    seen["api_endpoints"],
                    kind="api_endpoint",
                    value=url,
                    source=source,
                    path=pseudo_path,
                    line=line,
                    confidence="high" if "turnosaloha.com" in url else "medium",
                )
        for match in DOMAIN_PATTERN.finditer(text):
            domain = _normalize_domain(match.group(0))
            if domain in NOISE_DOMAINS or not _is_likely_domain(domain):
                continue
            _append_finding(
                findings["domains"],
                seen["domains"],
                kind="domain",
                value=domain,
                source=source,
                path=pseudo_path,
                line=_line_for_offset(text, match.start()),
                confidence=_domain_confidence(domain),
            )
        for secret_name, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(text):
                value = _normalize_url(match.group(0))
                if not _should_keep_secret_candidate(secret_name, value):
                    continue
                _append_finding(
                    findings["candidate_secrets"],
                    seen["candidate_secrets"],
                    kind=secret_name,
                    value=value,
                    source=source,
                    path=pseudo_path,
                    line=_line_for_offset(text, match.start()),
                    confidence="medium" if secret_name != "sentry_dsn" else "low",
                )
        _scan_private_key_blocks(
            text,
            source=source,
            path=pseudo_path,
            findings=findings,
            seen=seen,
        )
    return findings


def _extract_mobsf_vulnerabilities(
    report_json: dict[str, Any],
    *,
    manifest_path: Path | None = None,
    apk_path: Path | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    rule_index: dict[str, int] = {}
    default_manifest_path = manifest_path or Path("MobSF/AndroidManifest.xml")
    default_binary_path = apk_path or Path("MobSF/binary")
    for path_parts, node in _iter_nested_values(report_json):
        if not isinstance(node, dict):
            continue
        title = (
            node.get("title")
            or node.get("name")
            or node.get("issue")
            or node.get("warning")
            or node.get("rule")
        )
        description = (
            node.get("description")
            or node.get("details")
            or node.get("summary")
            or node.get("message")
        )
        severity = _normalize_mobsf_severity(node.get("severity") or node.get("level"), default="medium")
        if not title or not description:
            continue
        file_hint = (
            node.get("file")
            or node.get("path")
            or node.get("filename")
            or node.get("source_file")
            or node.get("java_source")
        )
        section = ".".join(path_parts[:-1]).lower()
        if file_hint:
            evidence_path = Path(str(file_hint))
        elif _mobsf_prefers_manifest_evidence(str(title), str(description), section):
            evidence_path = default_manifest_path
        else:
            evidence_path = default_binary_path
        line = int(node.get("line") or node.get("line_no") or node.get("start_line") or 1)
        rule_id = f"mobsf.{_sanitize_artifact_name(str(title).lower(), fallback='finding')}"
        dedupe_key = (rule_id, str(evidence_path), line)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        cwe_values = node.get("cwe") or node.get("cwe_id") or []
        if isinstance(cwe_values, str):
            cwe = [cwe_values]
        elif isinstance(cwe_values, list):
            cwe = [str(item) for item in cwe_values if item]
        else:
            cwe = []
        owasp_values = node.get("owasp") or node.get("masvs") or []
        if isinstance(owasp_values, str):
            owasp = [owasp_values]
        elif isinstance(owasp_values, list):
            owasp = [str(item) for item in owasp_values if item]
        else:
            owasp = []
        finding = {
            "rule_id": rule_id,
            "title": str(title),
            "severity": severity,
            "confidence": "medium",
            "cwe": cwe,
            "owasp": owasp,
            "masvs": [],
            "references": ["MobSF static analysis"],
            "remediation": str(description),
            "source": "mobsf",
            "evidence": [
                {
                    "path": str(evidence_path),
                    "line": line,
                    "match": str(title),
                    "surface": "mobsf_report",
                }
            ],
        }
        existing_index = rule_index.get(rule_id)
        if existing_index is not None:
            existing = findings[existing_index]
            if _mobsf_duplicate_should_collapse(existing, finding):
                if _mobsf_evidence_quality(finding) > _mobsf_evidence_quality(existing):
                    findings[existing_index] = finding
                continue
        rule_index.setdefault(rule_id, len(findings))
        findings.append(finding)
    return findings


def _mobsf_prefers_manifest_evidence(title: str, description: str, section: str) -> bool:
    blob = f"{section} {title} {description}".lower().replace("_", " ")
    manifest_terms = (
        "manifest",
        "permission",
        "android version",
        "vulnerable unpatched",
        "minsdk",
        "min sdk",
        "targetsdk",
        "target sdk",
        "debuggable",
        "allowbackup",
        "allow backup",
        "cleartext",
        "usescleartexttraffic",
        "exported",
        "network security",
        "certificate",
        "android:",
    )
    return any(term in blob for term in manifest_terms)


def _first_evidence_path(finding: dict[str, Any]) -> str:
    evidence = finding.get("evidence") or []
    if isinstance(evidence, list) and evidence:
        first = evidence[0]
        if isinstance(first, dict):
            return str(first.get("path") or "")
    return ""


def _mobsf_evidence_quality(finding: dict[str, Any]) -> int:
    evidence = finding.get("evidence") or []
    first = evidence[0] if isinstance(evidence, list) and evidence else {}
    path = str(first.get("path") or "") if isinstance(first, dict) else ""
    line = int(first.get("line") or 1) if isinstance(first, dict) else 1
    score = 0
    if path.lower().endswith("androidmanifest.xml"):
        score += 40
    elif path and not _is_binary_evidence_path(path):
        score += 20
    if line > 1:
        score += 2
    severity_score = {"high": 3, "medium": 2, "low": 1}.get(str(finding.get("severity") or "").lower(), 0)
    return score + severity_score


def _mobsf_duplicate_should_collapse(existing: dict[str, Any], candidate: dict[str, Any]) -> bool:
    existing_path = _first_evidence_path(existing)
    candidate_path = _first_evidence_path(candidate)
    if _is_binary_evidence_path(existing_path) or _is_binary_evidence_path(candidate_path):
        return True
    if existing_path.lower().endswith("androidmanifest.xml") or candidate_path.lower().endswith("androidmanifest.xml"):
        return True
    return False


def _merge_vulnerability_findings(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, int], dict[str, Any]] = {}
    for group in groups:
        for item in group:
            evidence = item.get("evidence") or []
            first_evidence = evidence[0] if evidence else {}
            key = (
                str(item.get("rule_id") or item.get("title") or "unknown"),
                str(first_evidence.get("path") or ""),
                int(first_evidence.get("line") or 1),
            )
            if key not in merged:
                merged[key] = item
    severity_order = {"high": 0, "medium": 1, "low": 2}
    return sorted(
        merged.values(),
        key=lambda item: (
            severity_order.get(str(item.get("severity")), 3),
            str(item.get("title") or item.get("rule_id") or ""),
        ),
    )


def _annotate_vulnerability_evidence_snippets(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    annotated: list[dict[str, Any]] = []
    for item in vulnerabilities:
        enriched = dict(item)
        evidence_items: list[dict[str, Any]] = []
        for evidence in item.get("evidence", []):
            entry = dict(evidence)
            snippet = _evidence_snippet(str(entry.get("path") or ""), int(entry.get("line") or 1))
            if snippet:
                entry["snippet"] = snippet
            evidence_items.append(entry)
        enriched["evidence"] = evidence_items
        annotated.append(enriched)
    return annotated


def _merge_value_findings(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    items: list[dict[str, Any]] = []
    for group in groups:
        items.extend(group)
    for item in sorted(items, key=_finding_priority):
        key = _normalize_url(str(item.get("value", "")))
        if key not in merged:
            merged[key] = dict(item)
            merged[key]["sources"] = [str(item.get("source", "unknown"))]
            continue
        existing = merged[key]
        source = str(item.get("source", "unknown"))
        sources = existing.setdefault("sources", [str(existing.get("source", "unknown"))])
        if source not in sources:
            sources.append(source)
        _merge_finding_metadata(existing, item)
    return sorted(merged.values(), key=_finding_priority)


def _summarize_result(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "command": result.get("command", []),
        "ok": bool(result.get("ok")),
        "exit_code": result.get("exit_code"),
        "stdout": _truncate(str(result.get("stdout", ""))),
        "stderr": _truncate(str(result.get("stderr", ""))),
        **({"error": result["error"]} if result.get("error") else {}),
    }


def _write_command_output(path: Path, result: dict[str, Any]) -> None:
    parts = []
    stdout = str(result.get("stdout", ""))
    stderr = str(result.get("stderr", ""))
    if stdout:
        parts.append(stdout)
    if stderr:
        parts.append(stderr)
    path.write_text("\n".join(parts), encoding="utf-8", errors="ignore")


def _parse_rabin2_info(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        key, _, value = stripped.partition(" ")
        if not _:
            continue
        parsed[key.strip()] = value.strip()
    return parsed


def _assess_elf_legibility(info: dict[str, str], *, strings_count: int, urls_count: int) -> dict[str, Any]:
    stripped = info.get("stripped", "").lower() == "true"
    havecode = info.get("havecode", "").lower() == "true"
    if not havecode:
        return {
            "level": "low",
            "summary": "No executable code was identified in the ELF metadata.",
        }
    if not stripped:
        return {
            "level": "high",
            "summary": "The ELF is not stripped, so deep reverse engineering should be relatively readable.",
        }
    if strings_count >= 200 or urls_count > 0:
        return {
            "level": "medium",
            "summary": (
                "The ELF is stripped, but it still exposes enough strings and imported behavior "
                "for IOC extraction and guided decompilation."
            ),
        }
    return {
        "level": "low",
        "summary": "The ELF is stripped and exposes little high-signal text, so deeper reversing will rely on disassembly.",
    }


def _build_elf_static_notes(
    info: dict[str, str],
    *,
    legibility: dict[str, Any],
    findings: dict[str, list[dict[str, Any]]],
) -> list[str]:
    notes = [
        str(legibility["summary"]),
        "This ELF lane is focused on static extraction of IPs, domains, hostnames, APIs, endpoints and candidate secrets.",
        f"Binary analysis playbook: {STATIC_BINARY_ANALYSIS_PLAYBOOK}",
    ]
    arch = str(info.get("arch", "")).lower()
    bits = str(info.get("bits", ""))
    if arch == "arm" and bits == "32":
        notes.append(
            "ARM32 follow-up hint: arguments usually flow through R0-R3, the return value through R0, and function prologues commonly save {fp, lr} before branching back with pop {fp, pc}."
        )
    if info.get("stripped", "").lower() == "true":
        notes.append(
            "Because the binary is stripped, prioritize xrefs from persisted strings and imported network/crypto functions before attempting broad decompilation."
        )
    if findings.get("endpoints") or findings.get("api_endpoints"):
        notes.append(
            "Recovered endpoints should be used as anchors in Ghidra/radare2 to trace request construction, registry parsing and update/install flows."
        )
    if findings.get("candidate_secrets"):
        notes.append(
            "Candidate secrets from the static pass still require manual validation against code paths and surrounding context before treating them as operational credentials."
        )
    return notes


def _run_elf_baseline(sample: Path, run_dir: Path) -> dict[str, Any]:
    reports = {
        "file": run_dir / "file.txt",
        "readelf_header": run_dir / "readelf-header.txt",
        "readelf_dynamic": run_dir / "readelf-dynamic.txt",
        "readelf_symbols": run_dir / "readelf-symbols.txt",
        "objdump_symbols": run_dir / "objdump-symbols.txt",
        "rabin2_info": run_dir / "rabin2-info.txt",
        "rabin2_strings": run_dir / "rabin2-strings.txt",
        "strings": run_dir / "strings.txt",
    }
    full_results = {
        "file": _run_full(["file", str(sample)], timeout=120),
        "readelf_header": _run_full(["readelf", "-h", str(sample)], timeout=120),
        "readelf_dynamic": _run_full(["readelf", "-d", str(sample)], timeout=120),
        "readelf_symbols": _run_full(["readelf", "-Ws", str(sample)], timeout=900),
        "objdump_symbols": _run_full(["objdump", "-T", str(sample)], timeout=900),
        "rabin2_info": _run_full(["rabin2", "-I", str(sample)], timeout=120),
        "rabin2_strings": _run_full(["rabin2", "-zz", str(sample)], timeout=900),
        "strings": _run_full(["strings", "-a", "-n", "6", str(sample)], timeout=900),
    }
    if (
        not full_results["objdump_symbols"]["ok"]
        and "not a dynamic object" in str(full_results["objdump_symbols"].get("stderr", "")).lower()
    ):
        full_results["objdump_symbols"] = _run_full(["objdump", "-t", str(sample)], timeout=900)
    for key, report_path in reports.items():
        _write_command_output(report_path, full_results[key])
    return {
        "results": {key: _summarize_result(value) for key, value in full_results.items()},
        "reports": {key: str(path) for key, path in reports.items()},
        "outputs": {key: str(value.get("stdout", "")) for key, value in full_results.items()},
        "metadata": _parse_rabin2_info(str(full_results["rabin2_info"].get("stdout", ""))),
    }


def _analyze_embedded_elf(sample: Path, run_dir: Path) -> dict[str, Any]:
    baseline = _run_elf_baseline(sample, run_dir)
    strings_findings = _extract_text_blob_findings(
        baseline["outputs"].get("strings", ""),
        source="strings_static",
        path=Path(baseline["reports"]["strings"]),
        include_ips=True,
    )
    rabin2_findings = _extract_text_blob_findings(
        baseline["outputs"].get("rabin2_strings", ""),
        source="rabin2_strings",
        path=Path(baseline["reports"]["rabin2_strings"]),
        include_ips=True,
    )
    domains = _filter_noise_value_findings(
        _merge_value_findings(strings_findings["domains"], rabin2_findings["domains"])
    )
    urls = _filter_noise_value_findings(
        _merge_value_findings(strings_findings["urls"], rabin2_findings["urls"])
    )
    repo_urls = _merge_value_findings(strings_findings["repo_urls"], rabin2_findings["repo_urls"])
    endpoints = _filter_noise_value_findings(
        _merge_value_findings(
            strings_findings.get("endpoints", []),
            rabin2_findings.get("endpoints", []),
            strings_findings["api_endpoints"],
            rabin2_findings["api_endpoints"],
        )
    )
    api_endpoints = _filter_noise_value_findings(
        _merge_value_findings(
            strings_findings["api_endpoints"],
            rabin2_findings["api_endpoints"],
        )
    )
    ips = _merge_value_findings(strings_findings["ips"], rabin2_findings["ips"])
    candidate_secrets = _merge_candidate_secret_findings(
        strings_findings["candidate_secrets"],
        rabin2_findings["candidate_secrets"],
    )
    decoded_hits = strings_findings["decoded_hits"] + [
        item for item in rabin2_findings["decoded_hits"] if item not in strings_findings["decoded_hits"]
    ]
    endpoint_rejected_candidates = _merge_endpoint_rejected_findings(
        strings_findings.get("endpoint_rejected_candidates", []),
        rabin2_findings.get("endpoint_rejected_candidates", []),
    )
    info = baseline["metadata"]
    legibility = _assess_elf_legibility(
        info,
        strings_count=len(baseline["outputs"].get("strings", "").splitlines()),
        urls_count=len(urls),
    )
    scan_errors: list[str] = []
    for tool_name, result in baseline["results"].items():
        if result["ok"]:
            continue
        scan_errors.append(_format_tool_failure(tool_name, result))
    return {
        "sample_path": str(sample),
        "ok": all(result["ok"] for result in baseline["results"].values()),
        "metadata": info,
        "legibility": legibility,
        "errors": scan_errors,
        "artifacts": baseline["reports"],
        "raw_results": baseline["results"],
        "findings": {
            "domains": domains,
            "ips": ips,
            "urls": urls,
            "repo_urls": repo_urls,
            "endpoints": endpoints,
            "api_endpoints": api_endpoints,
            "endpoint_rejected_candidates": endpoint_rejected_candidates,
            "candidate_secrets": candidate_secrets,
            "decoded_hits": decoded_hits,
        },
        "summary": {
            "domains_count": len(domains),
            "ips_count": len(ips),
            "urls_count": len(urls),
            "repo_urls_count": len(repo_urls),
            "endpoints_count": len(endpoints),
            "api_endpoints_count": len(api_endpoints),
            "candidate_secrets_count": len(candidate_secrets),
            "decoded_hits_count": len(decoded_hits),
        },
    }


def _prepare_firmware_inputs(blob: Path, run_dir: Path) -> dict[str, Any]:
    extracted_dir = run_dir / "container-input"
    input_files: list[Path]
    container_type = "raw"

    if zipfile.is_zipfile(blob):
        container_type = "zip"
        extracted_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(blob) as archive:
            archive.extractall(extracted_dir)
        input_files = sorted(path for path in extracted_dir.rglob("*") if path.is_file())
    elif tarfile.is_tarfile(blob):
        container_type = "tar"
        extracted_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(blob) as archive:
            archive.extractall(extracted_dir)
        input_files = sorted(path for path in extracted_dir.rglob("*") if path.is_file())
    else:
        extracted_dir = blob.parent
        input_files = [blob]

    return {
        "container_type": container_type,
        "expanded": container_type != "raw",
        "source_root": extracted_dir,
        "input_files": input_files,
    }


def _tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _tool_command(name: str) -> str:
    return shutil.which(name) or name


def _run_optional_tool(
    tool_name: str,
    command: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    if not _tool_available(tool_name):
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "error": f"missing_tool:{tool_name}",
            "skipped": True,
        }
    return _run(command, cwd=cwd, timeout=timeout)


def _skipped_tool_result(command: list[str], reason: str) -> dict[str, Any]:
    return {
        "command": command,
        "ok": True,
        "exit_code": 0,
        "stdout": "",
        "stderr": "",
        "skipped": True,
        "reason": reason,
    }


def _capa_rules_dir() -> str | None:
    candidate = Path(os.environ.get("SCANNER_CAPA_RULES_DIR") or "/opt/scanner/capa-rules")
    try:
        if candidate.is_dir() and any(candidate.rglob("*.yml")):
            return str(candidate)
        if candidate.is_dir() and any(candidate.rglob("*.yaml")):
            return str(candidate)
    except Exception:
        return None
    return None


def _is_jadx_progress_log(prefix: str, detail: str) -> bool:
    tool_name = prefix.split("[", 1)[0].strip().lower()
    if tool_name != "jadx":
        return False
    lines = [line.strip() for line in detail.splitlines() if line.strip()]
    if not lines:
        return False
    if re.search(r"(?i)\b(?:error|exception|failed|fatal|traceback)\b", detail):
        return False
    info_lines = [line for line in lines[:20] if re.match(r"^INFO\s+-\s+", line)]
    return bool(info_lines) and len(info_lines) == min(len(lines), 20)


def _format_tool_failure(prefix: str, result: dict[str, Any]) -> str:
    detail = result.get("error") or result.get("stderr") or result.get("stdout") or "tool failed"
    text = str(detail).strip()
    tool_name = prefix.split("[", 1)[0].strip().lower()
    if tool_name == "jadx":
        diagnostics = result.get("jadx_diagnostics")
        primary = diagnostics.get("primary") if isinstance(diagnostics, dict) else None
        if isinstance(primary, dict):
            exit_code = primary.get("exit_code")
            errors_count = primary.get("errors_count")
            log_path = primary.get("log_path")
            fallback = diagnostics.get("fallback") if isinstance(diagnostics, dict) else None
            fallback_status = ""
            if isinstance(fallback, dict):
                fallback_status = (
                    f"; fallback_exit_code={fallback.get('exit_code')}; "
                    f"fallback_ok={bool(fallback.get('ok'))}"
                )
            return (
                f"{prefix}: jadx no completó la decompilación "
                f"(exit_code={exit_code}; errores={errors_count}{fallback_status}); "
                f"log={log_path}."
            )
    if _is_jadx_progress_log(prefix, text):
        exit_code = result.get("exit_code")
        exit_label = f"exit_code={exit_code}" if exit_code is not None else "sin exit_code"
        return (
            f"{prefix}: jadx no completó la decompilación ({exit_label}); "
            "se conservaron los artefactos parciales y el log crudo en raw_results."
        )
    if not text:
        text = "tool failed"
    return f"{prefix}: {text[:400]}"


def _append_scan_error(errors: list[str], prefix: str, result: dict[str, Any]) -> None:
    if result.get("ok"):
        return
    errors.append(_format_tool_failure(prefix, result))


def _record_methodology_step(
    steps: list[dict[str, Any]],
    *,
    phase: str,
    title: str,
    status: str,
    reason: str,
    artifacts: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    steps.append(
        {
            "phase": phase,
            "title": title,
            "status": status,
            "reason": reason,
            "artifacts": list(artifacts or []),
            "details": details or {},
        }
    )


def _read_kv_file(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        data[key.strip()] = value.strip()
    return data


def _iter_existing_roots(paths: list[Path]) -> list[Path]:
    return [path for path in paths if isinstance(path, Path) and path.exists()]


def _iter_files(roots: list[Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for root in _iter_existing_roots(roots):
        if root.is_file():
            if root not in seen:
                files.append(root)
                seen.add(root)
            continue
        for path in root.rglob("*"):
            if path.is_file() and path not in seen:
                files.append(path)
                seen.add(path)
    return files


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _find_named_files(roots: list[Path], names: set[str]) -> list[Path]:
    lowered = {name.lower() for name in names}
    return [path for path in _iter_files(roots) if path.name.lower() in lowered]


def _find_relative_marker(roots: list[Path], marker: str) -> Path | None:
    marker_path = Path(marker)
    for root in _iter_existing_roots(roots):
        candidate = root / marker_path
        if candidate.exists():
            return candidate
    return None


def _load_secret_scan_policy() -> dict[str, Any]:
    loaded = load_platform_secret_scan_config(PLATFORM_LOCAL_CONFIG_PATH)
    return dict(loaded["config"])


def _load_materialization_policy() -> dict[str, Any]:
    loaded = load_platform_materialization_config(PLATFORM_LOCAL_CONFIG_PATH)
    return dict(loaded["config"])


def _artifact_type_allowed_by_policy(policy: dict[str, Any], key: str, artifact_type: str, *, default: bool) -> bool:
    configured = policy.get(key)
    if configured is None:
        return default
    if isinstance(configured, str):
        configured_values = {configured.strip().lower()}
    else:
        try:
            configured_values = {str(item).strip().lower() for item in configured if str(item).strip()}
        except TypeError:
            return default
    if "*" in configured_values or "all" in configured_values:
        return True
    normalized = normalize_artifact_type(artifact_type)
    return normalized in configured_values


def _post_persist_materialization_enabled(artifact_type: str) -> bool:
    policy = _load_materialization_policy()
    return _artifact_type_allowed_by_policy(
        policy,
        "post_persist_artifact_types",
        artifact_type,
        default=normalize_artifact_type(artifact_type) != "apk",
    )


def _post_persist_secret_rescan_enabled(artifact_type: str) -> bool:
    policy = _load_secret_scan_policy()
    return _artifact_type_allowed_by_policy(
        policy,
        "post_persist_rescan_artifact_types",
        artifact_type,
        default=normalize_artifact_type(artifact_type) != "apk",
    )


def _load_intelligence_policy() -> dict[str, Any]:
    loaded = load_platform_intelligence_config(PLATFORM_LOCAL_CONFIG_PATH)
    return dict(loaded["config"])


def _is_probable_text_bytes(data: bytes, suffix: str = "") -> bool:
    if not data:
        return True
    if b"\x00" in data:
        return False
    printable = _printable_ratio(data)
    if suffix.lower() in SECRET_SCAN_TEXT_EXTENSIONS:
        return printable >= 0.6
    return printable >= 0.9


def _read_head_bytes(path: Path, size: int = 8192) -> bytes:
    try:
        return path.read_bytes()[:size]
    except Exception:
        return b""


def _looks_zip_archive(path: Path, head: bytes) -> bool:
    return head.startswith(b"PK\x03\x04") or path.suffix.lower() in {".apk", ".apex", ".jar", ".zip"}


def _looks_tar_archive(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in {".tar", ".tgz"}:
        return True
    return path.name.lower().endswith(".tar.gz")


def _looks_elf_binary(head: bytes) -> bool:
    return head.startswith(b"\x7fELF")


def _looks_dex_binary(head: bytes) -> bool:
    return head.startswith(b"dex\n")


def _detect_secret_scan_kind(path: Path, head: bytes) -> str:
    suffix = path.suffix.lower()
    name = path.name
    sensitive_classification = _classify_sensitive_secret_artifact(path)
    if sensitive_classification:
        classification, _ = sensitive_classification
        if "keystore" in classification:
            return "keystore"
        if "private_key" in classification:
            return "certificate"
        return "secret_file"
    if name == "AndroidManifest.xml":
        return "android_manifest"
    if "network_security_config" in name.lower():
        return "android_network_security_config"
    if suffix in FIRMWARE_KEYSTORE_EXTENSIONS:
        return "keystore"
    if suffix in FIRMWARE_CERT_EXTENSIONS or suffix == ".key":
        return "certificate"
    if _looks_elf_binary(head):
        return "elf"
    if _looks_dex_binary(head):
        return "dex"
    if _looks_zip_archive(path, head):
        return "archive"
    if _looks_tar_archive(path):
        return "archive"
    guessed_type = mimetypes.guess_type(path.name)[0] or ""
    if guessed_type.startswith("image/"):
        return "image"
    if guessed_type.startswith("audio/"):
        return "audio"
    if guessed_type.startswith("video/"):
        return "video"
    if _is_probable_text_bytes(head, suffix):
        return "text"
    return "binary"


def _estimate_container_depth(relative_path: Path) -> int:
    return max(0, sum(1 for part in relative_path.parts[:-1] if part in SECRET_SCAN_CONTAINER_MARKERS) - 1)


def _secret_scan_primary_root_names(artifact_type: str) -> set[str]:
    if artifact_type == "apk":
        return set(APK_SECRET_SCAN_PRIMARY_DIRS)
    if artifact_type == "firmware":
        return set(FIRMWARE_SECRET_SCAN_PRIMARY_DIRS)
    return set()


def _should_promote_secret_scan_findings(relative_path: Path, artifact_type: str) -> bool:
    if artifact_type not in {"apk", "firmware"}:
        return True
    return bool(relative_path.parts and relative_path.parts[0] in _secret_scan_primary_root_names(artifact_type))


def _relative_path_is_under(path: Path, parent: Path) -> bool:
    if path == parent:
        return True
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _excluded_apk_observable_roots(base_dir: Path, report: dict[str, Any] | None) -> dict[Path, str]:
    if not isinstance(report, dict):
        return {}
    roots: dict[Path, str] = {}
    materialized_root = _readable_root(base_dir) / "materialized"
    for item in report.get("apk_inventory", []) or []:
        if not isinstance(item, dict) or not item.get("excluded_from_review"):
            continue
        reason = str(item.get("exclusion_reason") or item.get("classification") or "apk_excluded_from_review")
        candidates: list[Path] = []
        for key in ("path", "relative_path"):
            raw = str(item.get(key) or "").strip()
            if not raw:
                continue
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = base_dir / candidate
            candidates.append(candidate)
        for candidate in candidates:
            try:
                relative = candidate.resolve().relative_to(base_dir.resolve())
            except Exception:
                continue
            roots[relative] = reason
            if candidate.exists() and candidate.is_file():
                try:
                    materialized_relative = Path(READABLE_ROOT_DIRNAME) / "materialized" / _sanitize_materialization_target(str(relative), _sha256(candidate))
                    if (materialized_root / materialized_relative.name).exists():
                        roots[materialized_relative] = reason
                except Exception:
                    continue
    return roots


def _observable_promotion_exclusion_reason(relative_path: Path, excluded_roots: dict[Path, str]) -> str | None:
    for root, reason in excluded_roots.items():
        if _relative_path_is_under(relative_path, root):
            return reason
    return None


def _inventory_file_entry(
    base_dir: Path,
    artifact_type: str,
    path: Path,
    *,
    excluded_observable_roots: dict[Path, str] | None = None,
) -> dict[str, Any]:
    relative_path = path.relative_to(base_dir)
    head = _read_head_bytes(path)
    size = 0
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    promotion_exclusion_reason = _observable_promotion_exclusion_reason(relative_path, excluded_observable_roots or {})
    promote_findings = _should_promote_secret_scan_findings(relative_path, artifact_type) and not promotion_exclusion_reason
    return {
        "path": str(path),
        "relative_path": str(relative_path),
        "size": size,
        "sha256": _sha256(path),
        "mime_or_kind": _detect_secret_scan_kind(path, head),
        "container_depth": _estimate_container_depth(relative_path),
        "primary_layer": None,
        "secondary_layers": [],
        "coverage_status": "unseen",
        "coverage_reason": "pending",
        "findings_summary": {
            "candidate_secrets_count": 0,
            "domains_count": 0,
            "urls_count": 0,
            "endpoints_count": 0,
            "api_endpoints_count": 0,
        },
        "promote_findings": promote_findings,
        "observable_promotion_status": "excluded_apk_policy"
        if promotion_exclusion_reason
        else ("promoted" if promote_findings else "not_promoted"),
        "observable_promotion_reason": promotion_exclusion_reason or "",
    }


def _secret_scan_roots(base_dir: Path, artifact_type: str, report: dict[str, Any] | None) -> list[Path]:
    if artifact_type != "apk" or not isinstance(report, dict):
        return [base_dir]

    roots: list[Path] = []
    base_resolved = base_dir.resolve()
    artifacts = report.get("artifacts") or {}
    for raw_root in artifacts.get("scan_roots") or []:
        value = str(raw_root or "").strip()
        if not value:
            continue
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = base_dir / candidate
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if not resolved.exists():
            continue
        if resolved != base_resolved and base_resolved not in resolved.parents:
            continue
        roots.append(resolved)

    return roots or [base_dir]


def _secret_scan_inventory(base_dir: Path, artifact_type: str, *, report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    excluded_observable_roots = _excluded_apk_observable_roots(base_dir, report) if artifact_type == "firmware" else {}
    scan_roots = _secret_scan_roots(base_dir, artifact_type, report)
    for path in _iter_files(scan_roots):
        relative_path = path.relative_to(base_dir)
        if len(relative_path.parts) == 1 and relative_path.name in SECRET_SCAN_ROOT_GENERATED_FILES:
            continue
        inventory.append(
            _inventory_file_entry(
                base_dir,
                artifact_type,
                path,
                excluded_observable_roots=excluded_observable_roots,
            )
        )
    inventory.sort(key=lambda item: item["relative_path"])
    return inventory


def _record_secret_scan_layer(entry: dict[str, Any], layer: str) -> None:
    if not entry.get("primary_layer"):
        entry["primary_layer"] = layer
        return
    secondary_layers = entry.setdefault("secondary_layers", [])
    if layer not in secondary_layers and layer != entry.get("primary_layer"):
        secondary_layers.append(layer)


def _annotate_secret_scan_findings(
    findings: dict[str, list[dict[str, Any]]],
    *,
    canonical_path: str,
    layers: list[str],
) -> dict[str, list[dict[str, Any]]]:
    for bucket_name in ("domains", "urls", "repo_urls", "endpoints", "api_endpoints", "candidate_secrets", "ips"):
        for item in findings.get(bucket_name, []):
            item["canonical_path"] = canonical_path
            item_layers = list(item.get("layers") or [])
            for layer in layers:
                if layer and layer not in item_layers:
                    item_layers.append(layer)
            item["layers"] = item_layers
    for item in findings.get("endpoint_rejected_candidates", []):
        item["source_path"] = str(item.get("source_path") or canonical_path)
    return findings


def _summarize_secret_scan_findings(findings: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
    return {
        "candidate_secrets_count": len(findings.get("candidate_secrets", [])),
        "domains_count": len(findings.get("domains", [])),
        "ips_count": len(findings.get("ips", [])),
        "urls_count": len(findings.get("urls", [])),
        "endpoints_count": len(findings.get("endpoints", [])),
        "api_endpoints_count": len(findings.get("api_endpoints", [])),
    }


def _merge_secret_scan_bucket(
    current: dict[str, list[dict[str, Any]]],
    incoming: dict[str, list[dict[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    current["domains"] = _filter_noise_value_findings(
        _merge_value_findings(current.get("domains", []), incoming.get("domains", []))
    )
    current["urls"] = _filter_noise_value_findings(
        _merge_value_findings(current.get("urls", []), incoming.get("urls", []))
    )
    current["repo_urls"] = _merge_value_findings(current.get("repo_urls", []), incoming.get("repo_urls", []))
    current["endpoints"] = _filter_noise_value_findings(
        _merge_value_findings(current.get("endpoints", []), incoming.get("endpoints", []))
    )
    current["api_endpoints"] = _filter_noise_value_findings(
        _merge_value_findings(current.get("api_endpoints", []), incoming.get("api_endpoints", []))
    )
    current["ips"] = _merge_value_findings(current.get("ips", []), incoming.get("ips", []))
    current["candidate_secrets"] = _merge_candidate_secret_findings(
        current.get("candidate_secrets", []),
        incoming.get("candidate_secrets", []),
    )
    current["endpoint_rejected_candidates"] = _merge_endpoint_rejected_findings(
        current.get("endpoint_rejected_candidates", []),
        incoming.get("endpoint_rejected_candidates", []),
    )
    return current


def _extract_ascii_strings_from_binary(
    path: Path,
    *,
    chunk_size: int,
    max_bytes: int,
    max_strings: int,
) -> tuple[str, bool]:
    collected: list[str] = []
    seen: set[str] = set()
    carry = b""
    consumed = 0
    truncated = False
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % SECRET_SCAN_MIN_BINARY_STRING_LENGTH)
    try:
        with path.open("rb") as handle:
            while True:
                if consumed >= max_bytes:
                    truncated = True
                    break
                chunk = handle.read(min(chunk_size, max_bytes - consumed))
                if not chunk:
                    break
                consumed += len(chunk)
                window = carry + chunk
                for match in pattern.finditer(window):
                    value = match.group(0).decode("utf-8", errors="ignore").strip()
                    if not value or value in seen:
                        continue
                    seen.add(value)
                    collected.append(value)
                    if max_strings > 0 and len(collected) >= max_strings:
                        truncated = True
                        break
                if truncated:
                    break
                carry = window[-(SECRET_SCAN_MIN_BINARY_STRING_LENGTH - 1) :]
    except Exception:
        return "", False
    return "\n".join(collected), truncated


def _scan_secret_text_layer(path: Path) -> dict[str, list[dict[str, Any]]]:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return {"domains": [], "urls": [], "repo_urls": [], "endpoints": [], "api_endpoints": [], "ips": [], "candidate_secrets": [], "decoded_hits": []}
    if len(text.encode("utf-8", errors="ignore")) > SECRET_SCAN_MAX_TEXT_BYTES:
        text = text[:SECRET_SCAN_MAX_TEXT_BYTES]
    return _extract_text_blob_findings(text, source="secret_scan_text", path=path, include_ips=True)


def _scan_secret_binary_layer(path: Path, policy: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    strings_text, _ = _extract_ascii_strings_from_binary(
        path,
        chunk_size=int(policy.get("chunk_size") or 1048576),
        max_bytes=int(policy.get("max_binary_strings_bytes") or SECRET_SCAN_DEFAULT_MAX_BINARY_STRINGS_BYTES),
        max_strings=int(policy.get("max_binary_strings") or SECRET_SCAN_DEFAULT_MAX_BINARY_STRINGS),
    )
    if not strings_text:
        return {"domains": [], "urls": [], "repo_urls": [], "endpoints": [], "api_endpoints": [], "ips": [], "candidate_secrets": [], "decoded_hits": []}
    return _extract_text_blob_findings(strings_text, source="secret_scan_binary", path=path, include_ips=True)


def _scan_secret_specialized_layer(path: Path) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any] | None]:
    findings: dict[str, list[dict[str, Any]]] = {
        "domains": [],
        "urls": [],
        "repo_urls": [],
        "endpoints": [],
        "api_endpoints": [],
        "ips": [],
        "candidate_secrets": [],
        "decoded_hits": [],
    }
    blocked: dict[str, Any] | None = None
    suffix = path.suffix.lower()
    name = path.name.lower()

    if suffix in FIRMWARE_CERT_EXTENSIONS | {".key"}:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            text = ""
        if text:
            _scan_private_key_blocks(
                text,
                source="specialized_parser",
                path=path,
                findings=findings,
                seen={key: set() for key in findings if key != "decoded_hits"},
                note="specialized parser for PKI material",
            )
            if name == "androidmanifest.xml" or "network_security_config" in name:
                findings = _merge_secret_scan_bucket(
                    findings,
                    _extract_text_blob_findings(text, source="specialized_parser", path=path, include_ips=True),
                )

    if suffix in {".p12", ".pfx"}:
        result = _run_optional_tool(
            "openssl",
            [_tool_command("openssl"), "pkcs12", "-in", str(path), "-info", "-noout", "-passin", "pass:"],
            timeout=120,
        )
        if not result.get("ok"):
            blocked = {
                "path": str(path),
                "layer": "specialized_parser",
                "reason": str(result.get("error") or result.get("stderr") or result.get("stdout") or "tool failed").strip()[:400],
            }

    if path.name == "AndroidManifest.xml" or "network_security_config" in name:
        findings = _merge_secret_scan_bucket(findings, _scan_secret_text_layer(path))

    return findings, blocked


def _scan_secret_fallback_layer(path: Path, policy: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any] | None]:
    findings: dict[str, list[dict[str, Any]]] = {
        "domains": [],
        "urls": [],
        "repo_urls": [],
        "endpoints": [],
        "api_endpoints": [],
        "ips": [],
        "candidate_secrets": [],
        "decoded_hits": [],
    }
    blocked: dict[str, Any] | None = None
    suffix = path.suffix.lower()
    if path.name.lower() in SECRET_SCAN_ARCHIVE_NAMES or suffix in SECRET_SCAN_ARCHIVE_EXTENSIONS:
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as archive:
                    encrypted = any(info.flag_bits & 0x1 for info in archive.infolist())
                    if encrypted:
                        blocked = {
                            "path": str(path),
                            "layer": "fallback",
                            "reason": "encrypted_archive",
                        }
                    else:
                        sample_names = "\n".join(info.filename for info in archive.infolist()[:200])
                        findings = _extract_text_blob_findings(
                            sample_names,
                            source="secret_scan_fallback",
                            path=path,
                            include_ips=True,
                        )
                        return findings, None
            elif _looks_tar_archive(path):
                with tarfile.open(path) as archive:
                    sample_names = "\n".join(item.name for item in archive.getmembers()[:200])
                    findings = _extract_text_blob_findings(
                        sample_names,
                        source="secret_scan_fallback",
                        path=path,
                        include_ips=True,
                    )
                    return findings, None
        except (tarfile.TarError, zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
            blocked = {
                "path": str(path),
                "layer": "fallback",
                "reason": f"container_parse_failed:{exc}",
            }
            return findings, blocked

    head = _read_head_bytes(path, size=int(policy.get("chunk_size") or 1048576))
    tail = b""
    try:
        with path.open("rb") as handle:
            if path.stat().st_size > len(head):
                handle.seek(max(0, path.stat().st_size - len(head)))
                tail = handle.read(len(head))
    except Exception:
        tail = b""
    sample = b"\n".join(part for part in (head, tail) if part)
    if not sample:
        return findings, blocked
    try:
        text = sample.decode("utf-8", errors="ignore")
    except Exception:
        text = ""
    if not text:
        strings_text, _ = _extract_ascii_strings_from_binary(
            path,
            chunk_size=int(policy.get("chunk_size") or 1048576),
            max_bytes=int(policy.get("chunk_size") or 1048576),
        )
        text = strings_text
    if text:
        findings = _extract_text_blob_findings(text, source="secret_scan_fallback", path=path, include_ips=True)
    return findings, blocked


def _merge_apkleaks_secret_findings(
    report: dict[str, Any],
    findings: dict[str, list[dict[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    apkleaks_path = str(((report.get("artifacts") or {}).get("apkleaks_report")) or "").strip()
    if not apkleaks_path:
        return findings
    parsed = _safe_json_load(Path(apkleaks_path))
    if not isinstance(parsed, dict):
        return findings
    results = parsed.get("results")
    if not isinstance(results, list):
        return findings
    additions: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        matches = item.get("matches")
        if not name or not isinstance(matches, list):
            continue
        kind = {
            "Google_API_Key": "google_api_key",
            "Google_Cloud_Platform_OAuth": "google_cloud_platform_oauth",
        }.get(name)
        if not kind:
            continue
        for value in matches:
            normalized = str(value or "").strip()
            if not normalized or not _should_keep_secret_candidate(kind, normalized):
                continue
            additions.append(
                {
                    "kind": kind,
                    "value": normalized,
                    "source": "apkleaks",
                    "confidence": "medium",
                    "verified": "tool_output",
                    "layers": ["apkleaks"],
                    "canonical_path": apkleaks_path,
                    "location": {"path": apkleaks_path, "line": 1},
                    "note": f"Promoted from apkleaks result [{name}]",
                }
            )
    findings["candidate_secrets"] = _merge_candidate_secret_findings(findings.get("candidate_secrets", []), additions)
    return findings


def _run_exhaustive_secret_scan(
    persisted_dir: Path,
    *,
    artifact_type: str,
    report: dict[str, Any],
) -> dict[str, Any]:
    policy = _load_secret_scan_policy()
    inventory = _secret_scan_inventory(persisted_dir, artifact_type, report=report)
    merged_findings: dict[str, list[dict[str, Any]]] = {
        "domains": [],
        "urls": [],
        "repo_urls": [],
        "endpoints": [],
        "api_endpoints": [],
        "ips": [],
        "candidate_secrets": [],
    }
    blocked_items: list[dict[str, Any]] = []
    high_value_secret_files: list[dict[str, Any]] = []

    for entry in inventory:
        path = Path(entry["path"])
        kind = str(entry.get("mime_or_kind") or "")
        promote = bool(entry.get("promote_findings"))
        if entry.get("observable_promotion_status") == "excluded_apk_policy":
            entry["coverage_status"] = "skipped"
            entry["coverage_reason"] = f"observable_extraction_skipped:{entry.get('observable_promotion_reason') or 'apk_excluded'}"
            continue
        per_file_findings: dict[str, list[dict[str, Any]]] = {
            "domains": [],
            "urls": [],
            "repo_urls": [],
            "endpoints": [],
            "api_endpoints": [],
            "ips": [],
            "candidate_secrets": [],
            "decoded_hits": [],
        }
        had_success = False
        blocked_reasons: list[str] = []

        try:
            head = _read_head_bytes(path)
            if _is_probable_text_bytes(head, path.suffix.lower()):
                _record_secret_scan_layer(entry, "text_tree")
                per_file_findings = _merge_secret_scan_bucket(per_file_findings, _scan_secret_text_layer(path))
                had_success = True

            if kind in {"archive", "binary", "dex", "elf", "image", "audio", "video"} and kind != "text":
                _record_secret_scan_layer(entry, "binary_strings")
                per_file_findings = _merge_secret_scan_bucket(
                    per_file_findings,
                    _scan_secret_binary_layer(path, policy),
                )
                had_success = True

            if policy.get("enable_specialized_parsers") and (
                path.suffix.lower() in SECRET_SCAN_SENSITIVE_EXTENSIONS
                or path.name == "AndroidManifest.xml"
                or "network_security_config" in path.name.lower()
            ):
                _record_secret_scan_layer(entry, "specialized_parser")
                specialized_findings, specialized_blocked = _scan_secret_specialized_layer(path)
                per_file_findings = _merge_secret_scan_bucket(per_file_findings, specialized_findings)
                had_success = True
                if specialized_blocked:
                    blocked_reasons.append(str(specialized_blocked.get("reason") or "specialized_parser_blocked"))
                    blocked_items.append(
                        {
                            "path": str(path),
                            "relative_path": entry["relative_path"],
                            "layer": "specialized_parser",
                            "reason": str(specialized_blocked.get("reason") or "specialized_parser_blocked"),
                        }
                    )

            if not had_success:
                _record_secret_scan_layer(entry, "fallback")
                fallback_findings, fallback_blocked = _scan_secret_fallback_layer(path, policy)
                per_file_findings = _merge_secret_scan_bucket(per_file_findings, fallback_findings)
                if fallback_blocked:
                    blocked_reasons.append(str(fallback_blocked.get("reason") or "fallback_blocked"))
                    blocked_items.append(
                        {
                            "path": str(path),
                            "relative_path": entry["relative_path"],
                            "layer": "fallback",
                            "reason": str(fallback_blocked.get("reason") or "fallback_blocked"),
                        }
                    )
                    entry["coverage_status"] = "blocked"
                    entry["coverage_reason"] = blocked_reasons[-1]
                else:
                    had_success = True

            file_secret = _candidate_secret_finding_from_sensitive_file(
                path.name,
                source="filesystem_inventory",
                path=path,
                line=1,
                note="Sensitive authentication material file discovered by filename",
            )
            if file_secret:
                per_file_findings["candidate_secrets"] = _merge_candidate_secret_findings(
                    per_file_findings.get("candidate_secrets", []),
                    [file_secret],
                )

            per_file_findings = _annotate_secret_scan_findings(
                per_file_findings,
                canonical_path=str(path),
                layers=[str(entry.get("primary_layer") or ""), *[str(layer) for layer in entry.get("secondary_layers", [])]],
            )
            entry["findings_summary"] = _summarize_secret_scan_findings(per_file_findings)
            if had_success:
                entry["coverage_status"] = "analyzed"
                entry["coverage_reason"] = (
                    "specialized_parser_partial_block" if blocked_reasons else f"scanned_by:{entry.get('primary_layer')}"
                )
            elif entry["coverage_status"] == "unseen":
                entry["coverage_status"] = "blocked" if blocked_reasons else "error"
                entry["coverage_reason"] = blocked_reasons[0] if blocked_reasons else "no_scan_layer_completed"

            if promote:
                merged_findings = _merge_secret_scan_bucket(merged_findings, per_file_findings)

            classification, sensitivity = _classify_cert_keystore_artifact(path)
            if (
                entry["findings_summary"]["candidate_secrets_count"] > 0
                or sensitivity == "auth_material"
                or kind in {"android_manifest", "android_network_security_config"}
            ):
                high_value_secret_files.append(
                    {
                        "path": str(path),
                        "relative_path": entry["relative_path"],
                        "mime_or_kind": kind,
                        "classification": classification,
                        "sensitivity": sensitivity,
                        "layers": [entry.get("primary_layer"), *entry.get("secondary_layers", [])],
                        "candidate_secrets_count": entry["findings_summary"]["candidate_secrets_count"],
                    }
                )
        except Exception as exc:
            entry["coverage_status"] = "error"
            entry["coverage_reason"] = f"secret_scan_error:{exc.__class__.__name__}"
            blocked_items.append(
                {
                    "path": str(path),
                    "relative_path": entry["relative_path"],
                    "layer": str(entry.get("primary_layer") or "inventory"),
                    "reason": entry["coverage_reason"],
                }
            )

    for entry in inventory:
        entry.pop("promote_findings", None)

    merged_findings = _merge_apkleaks_secret_findings(report, merged_findings)
    coverage = {
        "total_files": len(inventory),
        "analyzed_files": sum(1 for item in inventory if item.get("coverage_status") == "analyzed"),
        "blocked_files": sum(1 for item in inventory if item.get("coverage_status") == "blocked"),
        "error_files": sum(1 for item in inventory if item.get("coverage_status") == "error"),
        "skipped_files": sum(1 for item in inventory if item.get("coverage_status") == "skipped"),
        "uncovered_files": sum(1 for item in inventory if item.get("coverage_status") == "unseen"),
        "by_layer": {
            "text_tree": sum(1 for item in inventory if item.get("primary_layer") == "text_tree" or "text_tree" in item.get("secondary_layers", [])),
            "binary_strings": sum(1 for item in inventory if item.get("primary_layer") == "binary_strings" or "binary_strings" in item.get("secondary_layers", [])),
            "specialized_parser": sum(1 for item in inventory if item.get("primary_layer") == "specialized_parser" or "specialized_parser" in item.get("secondary_layers", [])),
            "fallback": sum(1 for item in inventory if item.get("primary_layer") == "fallback" or "fallback" in item.get("secondary_layers", [])),
        },
        "by_kind": {},
    }
    for item in inventory:
        kind = str(item.get("mime_or_kind") or "unknown")
        coverage["by_kind"][kind] = int(coverage["by_kind"].get(kind) or 0) + 1

    high_value_secret_files.sort(
        key=lambda item: (
            -int(item.get("candidate_secrets_count") or 0),
            str(item.get("relative_path") or ""),
        )
    )

    return {
        "file_inventory": inventory,
        "secret_scan_layers_run": ["text_tree", "binary_strings", "specialized_parser", "fallback"],
        "secret_scan_coverage": coverage,
        "secret_scan_summary": {
            "candidate_secrets_count": len(merged_findings["candidate_secrets"]),
            "files_with_candidate_secrets": sum(
                1 for item in inventory if int((item.get("findings_summary") or {}).get("candidate_secrets_count") or 0) > 0
            ),
            "blocked_items_count": len(blocked_items),
            "high_value_secret_files_count": len(high_value_secret_files),
        },
        "blocked_items": blocked_items[:200],
        "high_value_secret_files": high_value_secret_files[:200],
        "findings": merged_findings,
    }


def _materialization_parser_tool(relative_path: Path, artifact_type: str) -> str:
    if not relative_path.parts:
        return "persisted"
    first = relative_path.parts[0]
    if first == READABLE_ROOT_DIRNAME:
        if len(relative_path.parts) > 1:
            second = relative_path.parts[1]
            if second == "apktool":
                return "apktool"
            if second == "jadx":
                return "jadx"
            if second == "rootfs":
                return "filesystem_extract"
            if second == "rootfs-mounts":
                return "filesystem_mount_extract"
            if second == "materialized":
                return "nested_materialization"
        return "artifact_materialization"
    if first == SCRIPT_RESULTS_DIRNAME:
        if len(relative_path.parts) > 2 and relative_path.parts[1] == "tool-outputs":
            second = relative_path.parts[2]
            if second == "embedded-elf":
                return "embedded_elf_triage"
            if second == "boot":
                return "boot_analysis"
            if second == "android-ota":
                return "firmware_extract"
        return "tool_output"
    if first == "container-input":
        return "container_extract"
    return {
        "apk": "artifact_materialization",
        "firmware": "firmware_materialization",
        "elf": "binary_materialization",
    }.get(artifact_type, "artifact_materialization")


def _materialization_entry(
    *,
    persisted_dir: Path,
    source_path: str,
    derived_path: Path,
    depth: int,
    status: str,
    reason: str | None = None,
    parser_tool: str,
) -> dict[str, Any]:
    relative_path = ""
    try:
        relative_path = str(derived_path.resolve().relative_to(persisted_dir.resolve()))
    except Exception:
        relative_path = str(derived_path)
    head = _read_head_bytes(derived_path) if derived_path.exists() and derived_path.is_file() else b""
    material_type = _detect_secret_scan_kind(derived_path, head) if derived_path.exists() and derived_path.is_file() else "unknown"
    size = 0
    try:
        size = derived_path.stat().st_size
    except OSError:
        size = 0
    return {
        "source_path": source_path,
        "derived_path": str(derived_path),
        "relative_path": relative_path,
        "material_type": material_type,
        "parser_tool": parser_tool,
        "depth": depth,
        "status": status,
        "reason": reason or "",
        "size": size,
    }


def _is_supported_materialization_container(path: Path, policy: dict[str, Any]) -> str | None:
    suffix = path.suffix.lower()
    if path.name.lower().endswith(".tar.gz"):
        suffix = ".tgz"
    container_type = MATERIALIZATION_CONTAINER_TYPE_BY_SUFFIX.get(suffix)
    if not container_type:
        return None
    enabled = {str(item).strip().lower() for item in policy.get("enabled_container_types", [])}
    if container_type not in enabled:
        return None
    return container_type


def _copy_fileobj_limited(source: Any, destination: Any, limit: int) -> int:
    written = 0
    while True:
        chunk = source.read(min(1024 * 1024, limit - written))
        if not chunk:
            break
        destination.write(chunk)
        written += len(chunk)
        if written >= limit:
            break
    return written


def _materialization_member_is_ignored(member_name: str) -> bool:
    normalized = str(member_name or "").replace("\\", "/").lower()
    return any(marker in normalized for marker in MATERIALIZATION_IGNORED_MEMBER_MARKERS)


def _container_archive_size_allowed(container_type: str, archive_path: Path, policy: dict[str, Any]) -> bool:
    try:
        archive_size = archive_path.stat().st_size
    except OSError:
        return False
    max_file_size = int(policy.get("max_file_size") or 0)
    max_total_bytes = int(policy.get("max_total_bytes") or 0)
    if container_type in MATERIALIZATION_7Z_CONTAINER_TYPES:
        return max_total_bytes <= 0 or archive_size <= max_total_bytes
    return max_file_size <= 0 or archive_size <= max_file_size


def _sanitize_materialization_target(relative_path: str, digest: str) -> str:
    label = relative_path.replace("/", "__").replace("\\", "__")
    return f"{_sanitize_artifact_name(label, fallback='archive')}-{digest[:12]}"


def _extract_zip_materialized(
    archive_path: Path,
    output_dir: Path,
    *,
    max_file_size: int,
    remaining_budget: int,
) -> tuple[list[tuple[str, Path]], int, str | None]:
    extracted: list[tuple[str, Path]] = []
    consumed = 0
    unsafe_members = 0
    resolved_output_dir = output_dir.resolve()
    try:
        with zipfile.ZipFile(archive_path) as archive:
            if any(info.flag_bits & 0x1 for info in archive.infolist()):
                return [], 0, "encrypted_archive"
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if not _zip_member_safe(info.filename) or _zip_info_is_symlink(info):
                    unsafe_members += 1
                    continue
                if _materialization_member_is_ignored(info.filename):
                    continue
                if consumed >= remaining_budget:
                    return extracted, consumed, "materialization_budget_exhausted"
                if info.file_size > max_file_size:
                    continue
                if consumed + info.file_size > remaining_budget:
                    return extracted, consumed, "materialization_budget_exhausted"
                target = (output_dir / info.filename).resolve()
                if not _is_relative_to(target, resolved_output_dir):
                    unsafe_members += 1
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as src, target.open("wb") as dst:
                    written = _copy_fileobj_limited(src, dst, info.file_size)
                consumed += written
                extracted.append((info.filename, target))
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
        return extracted, consumed, f"zip_extract_failed:{exc}"
    if unsafe_members:
        return extracted, consumed, f"unsafe_archive_members_skipped:{unsafe_members}"
    return extracted, consumed, None


def _extract_tar_materialized(
    archive_path: Path,
    output_dir: Path,
    *,
    max_file_size: int,
    remaining_budget: int,
) -> tuple[list[tuple[str, Path]], int, str | None]:
    extracted: list[tuple[str, Path]] = []
    consumed = 0
    try:
        with tarfile.open(archive_path) as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                if _materialization_member_is_ignored(member.name):
                    continue
                if consumed >= remaining_budget:
                    return extracted, consumed, "materialization_budget_exhausted"
                if member.size > max_file_size:
                    continue
                if consumed + member.size > remaining_budget:
                    return extracted, consumed, "materialization_budget_exhausted"
                extracted_member = archive.extractfile(member)
                if extracted_member is None:
                    continue
                target = output_dir / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                with extracted_member as src, target.open("wb") as dst:
                    written = _copy_fileobj_limited(src, dst, member.size)
                consumed += written
                extracted.append((member.name, target))
    except (tarfile.TarError, OSError, EOFError) as exc:
        return extracted, consumed, f"tar_extract_failed:{exc}"
    return extracted, consumed, None


def _extract_7z_materialized(
    archive_path: Path,
    output_dir: Path,
    *,
    max_file_size: int,
    remaining_budget: int,
) -> tuple[list[tuple[str, Path]], int, str | None]:
    extracted: list[tuple[str, Path]] = []
    consumed = 0
    command = [
        _tool_command("7z"),
        "x",
        "-y",
        f"-o{output_dir}",
        str(archive_path),
    ]
    for marker in MATERIALIZATION_IGNORED_MEMBER_MARKERS:
        command.append(f"-x!*{marker}")
    result = _run_optional_tool("7z", command, timeout=900)
    if not result.get("ok"):
        detail = str(result.get("error") or result.get("stderr") or "7z failed").strip()
        return extracted, consumed, f"7z_extract_failed:{detail[:160]}"

    for derived_file in sorted((path for path in output_dir.rglob("*") if path.is_file()), key=str):
        try:
            member_name = str(derived_file.relative_to(output_dir))
        except ValueError:
            member_name = derived_file.name
        if _materialization_member_is_ignored(member_name):
            try:
                derived_file.unlink()
            except OSError:
                pass
            continue
        try:
            file_size = derived_file.stat().st_size
        except OSError:
            continue
        if max_file_size > 0 and file_size > max_file_size:
            try:
                derived_file.unlink()
            except OSError:
                pass
            continue
        if remaining_budget > 0 and consumed + file_size > remaining_budget:
            return extracted, consumed, "materialization_budget_exhausted"
        consumed += file_size
        extracted.append((member_name, derived_file))
    return extracted, consumed, None


def _run_materialization_phase(
    persisted_dir: Path,
    *,
    artifact_type: str,
    report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    policy = _load_materialization_policy()
    materialized_root = _readable_root(persisted_dir) / "materialized"
    materialized_root.mkdir(parents=True, exist_ok=True)
    registry: list[dict[str, Any]] = []
    total_extracted_bytes = 0
    max_total_bytes = int(policy.get("max_total_bytes") or 0)
    max_depth = int(policy.get("max_depth") or 0)
    max_file_size = int(policy.get("max_file_size") or 0)

    base_files = [
        path
        for path in _iter_files([persisted_dir])
        if not _is_relative_to(path, materialized_root)
        and not (len(path.relative_to(persisted_dir).parts) == 1 and path.name in SECRET_SCAN_ROOT_GENERATED_FILES)
    ]
    for path in sorted(base_files, key=str):
        relative_path = path.relative_to(persisted_dir)
        registry.append(
            _materialization_entry(
                persisted_dir=persisted_dir,
                source_path=str(relative_path),
                derived_path=path,
                depth=_estimate_container_depth(relative_path),
                status="materialized",
                parser_tool=_materialization_parser_tool(relative_path, artifact_type),
            )
        )

    pending: list[tuple[Path, int]] = []
    for path in base_files:
        relative_path = path.relative_to(persisted_dir)
        container_type = _is_supported_materialization_container(path, policy)
        if not container_type:
            continue
        if _estimate_container_depth(relative_path) >= max_depth:
            continue
        if not _container_archive_size_allowed(container_type, path, policy):
            continue
        pending.append((path, _estimate_container_depth(relative_path)))

    processed: set[str] = set()
    while pending:
        archive_path, depth = pending.pop(0)
        archive_key = str(archive_path.resolve())
        if archive_key in processed:
            continue
        processed.add(archive_key)
        container_type = _is_supported_materialization_container(archive_path, policy)
        if not container_type:
            continue
        relative_path = archive_path.relative_to(persisted_dir)
        target_dir = materialized_root / _sanitize_materialization_target(str(relative_path), _sha256(archive_path))
        if target_dir.exists():
            shutil.rmtree(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        remaining_budget = max(0, max_total_bytes - total_extracted_bytes)
        if remaining_budget <= 0:
            registry.append(
                _materialization_entry(
                    persisted_dir=persisted_dir,
                    source_path=str(relative_path),
                    derived_path=target_dir,
                    depth=depth + 1,
                    status="blocked",
                    reason="materialization_budget_exhausted",
                    parser_tool=f"materialization_{container_type}",
                )
            )
            continue
        if container_type == "zip":
            extracted, consumed, error = _extract_zip_materialized(
                archive_path,
                target_dir,
                max_file_size=max_file_size,
                remaining_budget=remaining_budget,
            )
        elif container_type == "tar":
            extracted, consumed, error = _extract_tar_materialized(
                archive_path,
                target_dir,
                max_file_size=max_file_size,
                remaining_budget=remaining_budget,
            )
        elif container_type in MATERIALIZATION_7Z_CONTAINER_TYPES:
            extracted, consumed, error = _extract_7z_materialized(
                archive_path,
                target_dir,
                max_file_size=max_file_size,
                remaining_budget=remaining_budget,
            )
        else:
            extracted, consumed, error = [], 0, f"unsupported_container_type:{container_type}"
        total_extracted_bytes += consumed
        if error and not extracted:
            registry.append(
                _materialization_entry(
                    persisted_dir=persisted_dir,
                    source_path=str(relative_path),
                    derived_path=target_dir,
                    depth=depth + 1,
                    status="blocked",
                    reason=error,
                    parser_tool=f"materialization_{container_type}",
                )
            )
            continue
        for member_name, derived_file in extracted:
            registry.append(
                _materialization_entry(
                    persisted_dir=persisted_dir,
                    source_path=f"{relative_path}::{member_name}",
                    derived_path=derived_file,
                    depth=depth + 1,
                    status="materialized",
                    parser_tool=f"materialization_{container_type}",
                )
            )
            if depth + 1 >= max_depth:
                continue
            next_container_type = _is_supported_materialization_container(derived_file, policy)
            if not next_container_type:
                continue
            if not _container_archive_size_allowed(next_container_type, derived_file, policy):
                continue
            pending.append((derived_file, depth + 1))
        if error and extracted:
            registry.append(
                _materialization_entry(
                    persisted_dir=persisted_dir,
                    source_path=str(relative_path),
                    derived_path=target_dir,
                    depth=depth + 1,
                    status="blocked",
                    reason=error,
                    parser_tool=f"materialization_{container_type}",
                )
            )

    total_entries = len(registry)
    materialized_entries = sum(1 for item in registry if item.get("status") == "materialized")
    blocked_entries = sum(1 for item in registry if item.get("status") == "blocked")
    error_entries = sum(1 for item in registry if item.get("status") == "error")
    coverage = {
        "total_entries": total_entries,
        "materialized_entries": materialized_entries,
        "blocked_entries": blocked_entries,
        "error_entries": error_entries,
        "total_files": total_entries,
        "materialized_files": materialized_entries,
        "blocked_files": blocked_entries,
        "error_files": error_entries,
        "uncovered_files": 0,
        "by_material_type": {},
        "by_parser_tool": {},
        "total_extracted_bytes": total_extracted_bytes,
    }
    for item in registry:
        material_type = str(item.get("material_type") or "unknown")
        parser_tool = str(item.get("parser_tool") or "unknown")
        coverage["by_material_type"][material_type] = int(coverage["by_material_type"].get(material_type) or 0) + 1
        coverage["by_parser_tool"][parser_tool] = int(coverage["by_parser_tool"].get(parser_tool) or 0) + 1

    return {
        "readable_material_registry": registry[:5000],
        "materialization_coverage": coverage,
    }


def _secret_observable_type(item: dict[str, Any]) -> str:
    kind = str(item.get("kind") or "").strip().lower()
    if kind == "jwt":
        return "jwt"
    if kind in {
        "encrypted_api_key",
        "api_key",
        "google_api_key",
        "plaintext_api_key_file",
        "aws_access_key_id",
        "stripe_secret_key",
    }:
        return "api_key"
    if kind in {"google_cloud_platform_oauth"}:
        return "oauth_client_id"
    if kind in {"authorization_basic", "authorization_bearer", "github_token", "gitlab_token", "slack_token", "token", "client_secret"}:
        return "token"
    if "password" in kind or kind in {"hardcoded_password_or_token", "keystore_passphrase", "cert_keystore_password", "decrypt_key"}:
        return "password"
    if "hash" in kind:
        return "password_hash_candidate"
    if kind in {"encrypted_client_keystore", "keystore"}:
        return "keystore"
    if kind in {"pem_private_key", "private_key_material", "private_key"}:
        return "private_key"
    if kind in {"certificate", "cert", "ca_root"}:
        return "certificate"
    if kind == "secret_file":
        return "secret_file"
    return "unknown_secret"


def _secret_observable_kind_from_cert_classification(classification: str) -> str:
    normalized = str(classification or "").strip().lower()
    if normalized in {"keystore", "encrypted_client_keystore"}:
        return "keystore"
    if normalized == "private_key_material":
        return "private_key"
    if normalized in {"encrypted_api_key", "plaintext_api_key_file"}:
        return "api_key"
    if normalized == "keystore_passphrase":
        return "password"
    if normalized == "secret_file":
        return "secret_file"
    return "certificate"


def _build_observable_item(
    *,
    bucket: str,
    kind: str,
    raw_value: str,
    normalized_value: str,
    source_path: str,
    line: int,
    source_layer: str,
    confidence: str,
    tool_or_detector: str,
    evidence_snippet: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    snippet = _evidence_snippet(source_path, line, radius=1) if source_path else None
    item = {
        "kind": kind,
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "source_path": source_path,
        "location": {"path": source_path, "line": line},
        "source_layer": source_layer,
        "evidence_snippet": evidence_snippet or str((snippet or {}).get("text") or "").strip(),
        "snippet": snippet,
        "confidence": confidence,
        "tool_or_detector": tool_or_detector,
        "canonical_key": f"{bucket}:{kind}:{normalized_value}:{source_path}:{line}",
    }
    if extra:
        item.update(extra)
    return item


def _finding_context_extra(item: dict[str, Any]) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    for key in OPERATIONAL_CONTEXT_EXTRA_KEYS:
        value = item.get(key)
        if value not in (None, "", [], {}):
            extra[key] = value
    return extra


def _merge_observable_bucket(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in items:
        key = (
            str(item.get("kind") or ""),
            str(item.get("normalized_value") or ""),
            str(item.get("source_path") or ""),
            str((item.get("location") or {}).get("line") or 1),
        )
        if key not in merged:
            merged[key] = dict(item)
            merged[key]["sources"] = [str(item.get("tool_or_detector") or "unknown")]
            continue
        existing = merged[key]
        sources = existing.setdefault("sources", [str(existing.get("tool_or_detector") or "unknown")])
        detector = str(item.get("tool_or_detector") or "unknown")
        if detector not in sources:
            sources.append(detector)
        _merge_finding_metadata(existing, item)
    return sorted(
        merged.values(),
        key=lambda item: (
            {"high": 0, "medium": 1, "low": 2}.get(str(item.get("confidence") or "medium"), 3),
            str(item.get("normalized_value") or ""),
        ),
    )


def _observable_bucket_names() -> tuple[str, ...]:
    return ("domains", "urls", "endpoints", "ips", "secrets")


def _empty_observable_inventory() -> dict[str, list[dict[str, Any]]]:
    return {bucket_name: [] for bucket_name in _observable_bucket_names()}


def _extract_observable_occurrences(report: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    findings = report.get("findings", {}) or {}
    inventory = _empty_observable_inventory()

    for item in findings.get("domains", []) or []:
        location = item.get("location", {}) or {}
        value = str(item.get("value") or "").strip()
        normalized = _normalize_domain(value)
        if not normalized:
            continue
        source_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or 1)
        labels = [label for label in normalized.split(".") if label]
        root_domain = ".".join(labels[-2:]) if len(labels) >= 2 else normalized
        observable = _build_observable_item(
            bucket="domains",
            kind="domain",
            raw_value=value,
            normalized_value=normalized,
            source_path=source_path,
            line=line,
            source_layer=str((item.get("layers") or [item.get("source") or "unknown"])[0]),
            confidence=str(item.get("confidence") or "medium"),
            tool_or_detector=str(item.get("source") or "unknown"),
            evidence_snippet=_evidence_snippet_text(source_path, line),
            extra={
                **_finding_context_extra(item),
                "domain_kind": "subdomain" if len(labels) > 2 else "root_domain",
                "root_domain": root_domain,
            },
        )
        inventory["domains"].append(observable)

    endpoint_items = list(findings.get("endpoints", []) or []) + list(findings.get("api_endpoints", []) or [])
    for item in findings.get("urls", []) or []:
        location = item.get("location", {}) or {}
        value = str(item.get("value") or "").strip()
        source_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or 1)
        inventory["urls"].append(
            _build_observable_item(
                bucket="urls",
                kind="url",
                raw_value=value,
                normalized_value=_normalize_url(value),
                source_path=source_path,
                line=line,
                source_layer=str((item.get("layers") or [item.get("source") or "unknown"])[0]),
                confidence=str(item.get("confidence") or "medium"),
                tool_or_detector=str(item.get("source") or "unknown"),
                evidence_snippet=_evidence_snippet_text(source_path, line),
                extra=_finding_context_extra(item),
            )
        )

    for item in endpoint_items:
        location = item.get("location", {}) or {}
        value = str(item.get("value") or "").strip()
        source_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or 1)
        normalized_value = _normalize_url(value) if "://" in value else value
        inventory["endpoints"].append(
            _build_observable_item(
                bucket="endpoints",
                kind="endpoint",
                raw_value=value,
                normalized_value=normalized_value,
                source_path=source_path,
                line=line,
                source_layer=str((item.get("layers") or [item.get("source") or "unknown"])[0]),
                confidence=str(item.get("confidence") or "medium"),
                tool_or_detector=str(item.get("source") or "unknown"),
                evidence_snippet=_evidence_snippet_text(source_path, line),
                extra={
                    **_finding_context_extra(item),
                    "protocol_hint": str(item.get("protocol_hint") or _endpoint_protocol_hint(value)),
                    "endpoint_shape": str(item.get("endpoint_shape") or ("absolute_url" if "://" in value else "relative_path")),
                },
            )
        )

    for item in findings.get("ips", []) or []:
        location = item.get("location", {}) or {}
        value = str(item.get("value") or "").strip()
        source_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or 1)
        inventory["ips"].append(
            _build_observable_item(
                bucket="ips",
                kind="ip",
                raw_value=value,
                normalized_value=value,
                source_path=source_path,
                line=line,
                source_layer=str((item.get("layers") or [item.get("source") or "unknown"])[0]),
                confidence=str(item.get("confidence") or "medium"),
                tool_or_detector=str(item.get("source") or "unknown"),
                evidence_snippet=_evidence_snippet_text(source_path, line),
                extra={**_finding_context_extra(item), "classification": str(item.get("classification") or _classify_ip_value(value))},
            )
        )

    for item in findings.get("candidate_secrets", []) or []:
        location = item.get("location", {}) or {}
        value = str(item.get("value") or "").strip()
        source_path = str(item.get("canonical_path") or location.get("path") or "")
        line = int(location.get("line") or 1)
        inventory["secrets"].append(
            _build_observable_item(
                bucket="secrets",
                kind=_secret_observable_type(item),
                raw_value=value,
                normalized_value=value,
                source_path=source_path,
                line=line,
                source_layer=str((item.get("layers") or [item.get("source") or "unknown"])[0]),
                confidence=str(item.get("confidence") or "medium"),
                tool_or_detector=str(item.get("source") or "unknown"),
                evidence_snippet=_evidence_snippet_text(source_path, line),
                extra={**_finding_context_extra(item), "secret_kind": str(item.get("kind") or "unknown_secret")},
            )
        )

    for item in report.get("cert_keystore_inventory", []) or []:
        path = str(item.get("path") or "").strip()
        if not path:
            continue
        classification, sensitivity = _classify_cert_keystore_artifact(Path(path))
        observable_kind = _secret_observable_kind_from_cert_classification(classification)
        inventory["secrets"].append(
            _build_observable_item(
                bucket="secrets",
                kind=observable_kind,
                raw_value=Path(path).name,
                normalized_value=Path(path).name,
                source_path=path,
                line=1,
                source_layer="filesystem_inventory",
                confidence="medium",
                tool_or_detector="filesystem_inventory",
                evidence_snippet="",
                extra={"secret_kind": classification, "sensitivity": sensitivity},
            )
        )
    return inventory


def _persist_observable_raw_outputs(persisted_dir: Path, report: dict[str, Any]) -> dict[str, Any]:
    raw_root = _observable_raw_root(persisted_dir)
    raw_root.mkdir(parents=True, exist_ok=True)
    occurrences = _extract_observable_occurrences(report)
    raw_paths: dict[str, str] = {}
    for bucket_name in _observable_bucket_names():
        path = raw_root / f"{bucket_name}.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for item in occurrences[bucket_name]:
                handle.write(json.dumps(item, ensure_ascii=True) + "\n")
        raw_paths[bucket_name] = str(path)
    result = {
        "observable_raw_paths": raw_paths,
        "observable_summary_path": str(_observable_results_root(persisted_dir) / "summary.json"),
    }
    rejected_candidates = list(((report.get("findings") or {}).get("endpoint_rejected_candidates") or []))
    if rejected_candidates:
        rejected_path = raw_root / "endpoints_rejected.jsonl"
        with rejected_path.open("w", encoding="utf-8") as handle:
            for item in rejected_candidates:
                if isinstance(item, dict):
                    handle.write(json.dumps(item, ensure_ascii=True) + "\n")
        result["observable_endpoint_rejected_path"] = str(rejected_path)
    return result


def _load_observable_occurrences(report: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    inventory = _empty_observable_inventory()
    raw_paths = ((report.get("artifacts") or {}).get("observable_raw_paths") or {})
    if not isinstance(raw_paths, dict):
        extracted = _extract_observable_occurrences(report)
        legacy_inventory = report.get("observable_inventory", {}) or {}
        for payload in list(legacy_inventory.get("subdomains") or []):
            if isinstance(payload, dict):
                payload = dict(payload)
                payload.setdefault("domain_kind", "subdomain")
                payload.setdefault("root_domain", ".".join(str(payload.get("normalized_value") or "").split(".")[-2:]))
                extracted["domains"].append(payload)
        return extracted
    loaded_any = False
    for bucket_name in _observable_bucket_names():
        raw_path = str(raw_paths.get(bucket_name) or "").strip()
        if not raw_path and bucket_name == "endpoints":
            raw_path = str(raw_paths.get("api_endpoints") or "").strip()
        if not raw_path:
            continue
        try:
            lines = Path(raw_path).read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        loaded_any = True
        for raw_line in lines:
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                payload = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                inventory[bucket_name].append(payload)
    legacy_subdomains_path = str(raw_paths.get("subdomains") or "").strip()
    if legacy_subdomains_path:
        try:
            lines = Path(legacy_subdomains_path).read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        if lines:
            loaded_any = True
        for raw_line in lines:
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                payload = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                payload.setdefault("domain_kind", "subdomain")
                payload.setdefault("root_domain", ".".join(str(payload.get("normalized_value") or "").split(".")[-2:]))
                inventory["domains"].append(payload)
    return inventory if loaded_any else _extract_observable_occurrences(report)


def _build_observable_inventory(report: dict[str, Any]) -> dict[str, Any]:
    occurrences = _load_observable_occurrences(report)
    inventory = {
        bucket_name: _merge_observable_bucket(list(occurrences.get(bucket_name) or []))
        for bucket_name in _observable_bucket_names()
    }

    summary = {
        "total": sum(len(items) for items in inventory.values()),
        "total_observables": sum(len(items) for items in inventory.values()),
        "by_category": {name: len(items) for name, items in inventory.items()},
        "domains_count": len(inventory["domains"]),
        "urls_count": len(inventory["urls"]),
        "endpoints_count": len(inventory["endpoints"]),
        "ips_count": len(inventory["ips"]),
        "secrets_count": len(inventory["secrets"]),
    }
    return {"observable_inventory": inventory, "observable_summary": summary}


def _find_suffix_files(roots: list[Path], suffixes: set[str]) -> list[Path]:
    lowered = {suffix.lower() for suffix in suffixes}
    return [path for path in _iter_files(roots) if path.suffix.lower() in lowered]


def _classify_firmware_family(
    *,
    blob: Path,
    prepared: dict[str, Any],
    scan_roots: list[Path],
    unblob_runs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    scores = {name: 0 for name in FIRMWARE_FAMILY_PREFERENCE}
    scores["generic_blob"] = 1
    evidence: list[dict[str, Any]] = []

    marker_names = _find_named_files(scan_roots, ANDROID_OTA_MARKER_NAMES)
    metadata_path = _find_relative_marker(scan_roots, "META-INF/com/android/metadata")
    if metadata_path:
        scores["android_ota_ab"] += 5
        evidence.append({"type": "android_metadata", "value": str(metadata_path)})
    for marker in marker_names:
        if marker.name.lower() == "payload.bin":
            scores["android_ota_ab"] += 5
        elif marker.name.lower() in {"payload_properties.txt", "vbmeta.img", "vbmeta_system.img"}:
            scores["android_ota_ab"] += 3
        else:
            scores["android_ota_ab"] += 1
        evidence.append({"type": "android_marker", "value": str(marker)})

    container_type = str(prepared.get("container_type") or "raw")
    source_root = prepared.get("source_root")
    source_roots = [source_root] if isinstance(source_root, Path) else []
    source_files = _iter_files(source_roots)
    source_text = " ".join(str(path).lower() for path in source_files[:400])

    if any(token in source_text for token in ROUTER_ONT_HINTS):
        scores["router_ont_linux"] += 4
        for token in ROUTER_ONT_HINTS:
            if token in source_text:
                evidence.append({"type": "router_hint", "value": token})
                break

    if any(token in source_text for token in PACKAGED_AGENT_HINTS):
        scores["packaged_agent"] += 4
        for token in PACKAGED_AGENT_HINTS:
            if token in source_text:
                evidence.append({"type": "agent_hint", "value": token})
                break

    if container_type in {"zip", "tar"}:
        elf_candidates = _find_embedded_elf_files(source_roots, limit=4)
        shared_objects = [path for path in source_files if path.suffix.lower() == ".so"]
        if elf_candidates and (shared_objects or any(path.suffix.lower() in {".pem", ".ini", ".conf"} for path in source_files)):
            scores["packaged_agent"] += 5
            evidence.append(
                {
                    "type": "packaged_agent_layout",
                    "value": f"container={container_type};elfs={len(elf_candidates)};libs={len(shared_objects)}",
                }
            )

    if unblob_runs:
        unblob_blob = json.dumps(unblob_runs, ensure_ascii=True).lower()
        if any(token in unblob_blob for token in ("jffs2", "squashfs", "ubi", "ubifs", "erofs")):
            scores["router_ont_linux"] += 3
            evidence.append({"type": "filesystem_hint", "value": "filesystem signature from unblob"})

    best_family = max(
        FIRMWARE_FAMILY_PREFERENCE,
        key=lambda name: (scores[name], -FIRMWARE_FAMILY_PREFERENCE.index(name)),
    )
    best_score = scores[best_family]
    confidence = "low"
    if best_score >= 8:
        confidence = "high"
    elif best_score >= 4:
        confidence = "medium"

    if best_family == "generic_blob" and (container_type in {"zip", "tar"} and marker_names):
        best_family = "android_ota_ab"
        confidence = "medium"

    evidence.sort(key=lambda item: (item.get("type", ""), item.get("value", "")))
    return {
        "family_detected": best_family,
        "family_confidence": confidence,
        "family_evidence": evidence[:16],
        "scores": scores,
        "container_type": container_type,
        "analysis_plan_executed": [],
        "pivoted": False,
        "pivot_reason": None,
    }


def _merge_decoded_hits(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for group in groups:
        for item in group:
            key = (
                str(item.get("raw") or item.get("value") or ""),
                str((item.get("location") or {}).get("path") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(item)
            if len(merged) >= FINDINGS_PER_KIND_LIMIT:
                return merged
    return merged


def _aggregate_firmware_findings(
    *,
    text_findings: dict[str, Any],
    embedded_elf_results: list[dict[str, Any]],
    extra_groups: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    groups = list(extra_groups or [])
    domains = _filter_noise_value_findings(
        _merge_value_findings(
            text_findings.get("domains", []),
            *[group.get("domains", []) for group in groups],
            *[item["findings"]["domains"] for item in embedded_elf_results],
        )
    )
    ips = _merge_value_findings(
        text_findings.get("ips", []),
        *[group.get("ips", []) for group in groups],
        *[item["findings"]["ips"] for item in embedded_elf_results],
    )
    urls = _filter_noise_value_findings(
        _merge_value_findings(
            text_findings.get("urls", []),
            *[group.get("urls", []) for group in groups],
            *[item["findings"]["urls"] for item in embedded_elf_results],
        )
    )
    repo_urls = _merge_value_findings(
        text_findings.get("repo_urls", []),
        *[group.get("repo_urls", []) for group in groups],
        *[item["findings"]["repo_urls"] for item in embedded_elf_results],
    )
    endpoints = _filter_noise_value_findings(
        _merge_value_findings(
            text_findings.get("endpoints", []),
            *[group.get("endpoints", []) for group in groups],
            *[item["findings"].get("endpoints", []) for item in embedded_elf_results],
            text_findings.get("api_endpoints", []),
            *[group.get("api_endpoints", []) for group in groups],
            *[item["findings"]["api_endpoints"] for item in embedded_elf_results],
        )
    )
    api_endpoints = _filter_noise_value_findings(
        _merge_value_findings(
            text_findings.get("api_endpoints", []),
            *[group.get("api_endpoints", []) for group in groups],
            *[item["findings"]["api_endpoints"] for item in embedded_elf_results],
        )
    )
    candidate_secrets = _merge_candidate_secret_findings(
        text_findings.get("candidate_secrets", []),
        *[group.get("candidate_secrets", []) for group in groups],
        *[item["findings"]["candidate_secrets"] for item in embedded_elf_results],
    )
    decoded_hits = _merge_decoded_hits(
        text_findings.get("decoded_hits", []),
        *[group.get("decoded_hits", []) for group in groups],
        *[item["findings"]["decoded_hits"] for item in embedded_elf_results],
    )
    endpoint_rejected_candidates = _merge_endpoint_rejected_findings(
        text_findings.get("endpoint_rejected_candidates", []),
        *[group.get("endpoint_rejected_candidates", []) for group in groups],
        *[item["findings"].get("endpoint_rejected_candidates", []) for item in embedded_elf_results],
    )
    return {
        "domains": domains,
        "ips": ips,
        "urls": urls,
        "repo_urls": repo_urls,
        "endpoints": endpoints,
        "api_endpoints": api_endpoints,
        "endpoint_rejected_candidates": endpoint_rejected_candidates,
        "candidate_secrets": candidate_secrets,
        "decoded_hits": decoded_hits,
    }


def _run_embedded_elf_pass(scan_roots: list[Path], run_dir: Path) -> tuple[list[Path], list[dict[str, Any]], list[str]]:
    embedded_elf_files = _find_embedded_elf_files(scan_roots)
    embedded_elf_results: list[dict[str, Any]] = []
    scan_errors: list[str] = []
    for index, elf_path in enumerate(embedded_elf_files):
        safe_name = _sanitize_artifact_name(elf_path.stem or elf_path.name or f"elf-{index}", fallback=f"elf-{index}")
        elf_run_dir = run_dir / "embedded-elf" / f"{index:02d}-{safe_name}"
        elf_run_dir.mkdir(parents=True, exist_ok=True)
        result = _analyze_embedded_elf(elf_path, elf_run_dir)
        embedded_elf_results.append(result)
        for error in result["errors"]:
            scan_errors.append(f"embedded_elf[{Path(result['sample_path']).name}]: {error}")
    return embedded_elf_files, embedded_elf_results, scan_errors


def _collect_partition_file_info(image_path: Path) -> dict[str, Any]:
    info_result = _run_optional_tool("file", [_tool_command("file"), str(image_path)], timeout=120)
    description = ""
    if info_result.get("stdout"):
        stdout = str(info_result["stdout"]).strip()
        description = stdout.split(": ", 1)[-1] if ": " in stdout else stdout
    return {
        "path": str(image_path),
        "name": image_path.name,
        "size": image_path.stat().st_size if image_path.exists() else 0,
        "file_info": description,
        "tool_result": info_result,
    }


def _extract_partition_root(
    image_path: Path,
    *,
    output_dir: Path,
    scan_errors: list[str],
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    info = _collect_partition_file_info(image_path)
    description = str(info.get("file_info") or "").lower()
    result: dict[str, Any] = {
        "partition": image_path.stem,
        "image_path": str(image_path),
        "extract_dir": str(output_dir),
        "filesystem_type": "unknown",
        "status": "not_attempted",
        "tool": None,
        "result": None,
    }
    if "erofs" in description:
        result["filesystem_type"] = "erofs"
        command = [_tool_command("fsck.erofs"), f"--extract={output_dir}", str(image_path)]
        run_result = _run_optional_tool("fsck.erofs", command, timeout=FIRMWARE_OTA_TIMEOUT_SECONDS)
        result["tool"] = "fsck.erofs"
        result["result"] = run_result
        result["status"] = "success" if run_result.get("ok") else ("skipped" if run_result.get("skipped") else "failed")
        _append_scan_error(scan_errors, f"fsck.erofs[{image_path.name}]", run_result)
        return result
    if "ext2" in description or "ext3" in description or "ext4" in description:
        result["filesystem_type"] = "ext"
        command = [_tool_command("debugfs"), "-R", f"rdump / {output_dir}", str(image_path)]
        run_result = _run_optional_tool("debugfs", command, timeout=FIRMWARE_OTA_TIMEOUT_SECONDS)
        result["tool"] = "debugfs"
        result["result"] = run_result
        result["status"] = "success" if run_result.get("ok") else ("skipped" if run_result.get("skipped") else "failed")
        _append_scan_error(scan_errors, f"debugfs[{image_path.name}]", run_result)
        return result
    result["filesystem_type"] = description or "unknown"
    result["status"] = "unsupported"
    return result


def _collect_cert_keystore_inventory(roots: list[Path]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in _iter_files(roots):
        suffix = path.suffix.lower()
        sensitive_classification = _classify_sensitive_secret_artifact(path)
        if suffix not in FIRMWARE_CERT_EXTENSIONS | FIRMWARE_KEYSTORE_EXTENSIONS and not sensitive_classification:
            continue
        classification, sensitivity = _classify_cert_keystore_artifact(path)
        kind = "secret_file"
        if classification in {"keystore", "encrypted_client_keystore"} or suffix in FIRMWARE_KEYSTORE_EXTENSIONS:
            kind = "keystore"
        elif classification in {"private_key_material"}:
            kind = "private_key"
        elif classification in {"certificate", "public_ca", "integrity_certificate"}:
            kind = "certificate"
        items.append(
            {
                "path": str(path),
                "name": path.name,
                "kind": kind,
                "classification": classification,
                "sensitivity": sensitivity,
                "size": path.stat().st_size if path.exists() else 0,
            }
        )
    items.sort(key=lambda item: item["path"])
    return items[:200]


def _relative_inventory_path(path: Path, *, base_dir: Path | None = None) -> str | None:
    if base_dir is None:
        return None
    try:
        return str(path.resolve().relative_to(base_dir.resolve()))
    except ValueError:
        return path.name


def _classify_cert_keystore_artifact(path: Path) -> tuple[str, str]:
    suffix = path.suffix.lower()
    lowered = str(path).lower()
    name = path.name.lower()
    sensitive_classification = _classify_sensitive_secret_artifact(path)
    if sensitive_classification:
        return sensitive_classification
    if suffix in FIRMWARE_KEYSTORE_EXTENSIONS:
        return "keystore", "auth_material"
    if suffix == ".key":
        return "private_key_material", "auth_material"
    if any(token in lowered for token in ("privkey", "private", "client.key", "device.key")):
        return "private_key_material", "auth_material"
    if any(token in lowered for token in ("fsverity", "verity")):
        return "integrity_certificate", "public"
    if name == "ca.pem" or any(
        token in lowered
        for token in (
            "ca.root",
            "rootca",
            "root-ca",
            "root_ca",
            "certificateauthority",
            "cacert",
            "trust-anchor",
            "trust_anchor",
            "/cacerts/",
        )
    ):
        return "public_ca", "public"
    return "certificate", "unknown"


def _load_embedded_apk_review_policy() -> dict[str, Any]:
    loaded = load_platform_embedded_apk_review_config(PLATFORM_LOCAL_CONFIG_PATH)
    return dict(loaded["config"])


def _parse_aapt_badging(output: str) -> dict[str, str | None]:
    package_match = AAPT_PACKAGE_PATTERN.search(output)
    label_match = AAPT_LABEL_PATTERN.search(output)
    return {
        "package_name": package_match.group(1).strip() if package_match else None,
        "application_label": label_match.group(1).strip() if label_match else None,
    }


def _extract_apk_metadata(apk_path: Path) -> dict[str, Any]:
    aapt_result = _run_optional_tool("aapt", [_tool_command("aapt"), "dump", "badging", str(apk_path)], timeout=120)
    parsed = _parse_aapt_badging(str(aapt_result.get("stdout") or "")) if aapt_result.get("stdout") else {}
    package_name = str(parsed.get("package_name") or "").strip() or None
    application_label = str(parsed.get("application_label") or "").strip() or None
    source = "aapt" if package_name or application_label else None

    apkanalyzer_result: dict[str, Any] | None = None
    if not package_name:
        apkanalyzer_result = _run_optional_tool(
            "apkanalyzer",
            [_tool_command("apkanalyzer"), "manifest", "application-id", str(apk_path)],
            timeout=120,
        )
        if apkanalyzer_result.get("stdout"):
            candidate = str(apkanalyzer_result["stdout"]).strip().splitlines()[0].strip()
            if candidate:
                package_name = candidate
                source = "apkanalyzer"

    return {
        "package_name": package_name,
        "application_label": application_label,
        "metadata_source": source or ("aapt" if aapt_result.get("ok") else None),
        "metadata_tool_results": {
            "aapt": {
                "ok": aapt_result.get("ok", False),
                "skipped": aapt_result.get("skipped", False),
                "exit_code": aapt_result.get("exit_code"),
            },
            "apkanalyzer": {
                "ok": apkanalyzer_result.get("ok", False) if apkanalyzer_result else False,
                "skipped": apkanalyzer_result.get("skipped", False) if apkanalyzer_result else False,
                "exit_code": apkanalyzer_result.get("exit_code") if apkanalyzer_result else None,
            },
        },
    }


def _infer_apk_source_partition(path: Path) -> str | None:
    parts = list(path.parts)
    if "mnt" in parts:
        index = parts.index("mnt")
        if index + 1 < len(parts):
            return parts[index + 1]
    for candidate in ("system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "system_dlkm", "data"):
        if candidate in parts:
            return candidate
    return path.parent.name or None


def _classify_embedded_apk(
    *,
    package_name: str | None,
    apk_path: Path | None = None,
    application_label: str | None = None,
    policy: dict[str, Any],
) -> dict[str, Any]:
    if not bool(policy.get("enabled", True)):
        return {
            "classification": "manual_review_disabled",
            "excluded_from_review": True,
            "exclusion_reason": "La revision manual de APKs embebidas esta deshabilitada por configuracion.",
            "reviewable": False,
        }

    normalized_package = str(package_name or "").strip().lower()
    normalized_path = str(apk_path or "").replace("\\", "/").lower()
    normalized_name = Path(str(apk_path or "")).name.lower() if apk_path else ""
    normalized_label = str(application_label or "").strip().lower()
    if not normalized_package or not bool(policy.get("exclude_default_android", True)):
        return {
            "classification": "custom_or_oem",
            "excluded_from_review": False,
            "exclusion_reason": None,
            "reviewable": True,
        }

    aosp_core_packages = {str(value).strip().lower() for value in policy.get("aosp_core_packages", [])}
    aosp_core_prefixes = [str(value).strip().lower() for value in policy.get("aosp_core_prefixes", [])]
    google_base_packages = {str(value).strip().lower() for value in policy.get("google_base_packages", [])}
    google_base_prefixes = [str(value).strip().lower() for value in policy.get("google_base_prefixes", [])]
    third_party_base_packages = {str(value).strip().lower() for value in policy.get("third_party_base_packages", [])}
    third_party_base_prefixes = [str(value).strip().lower() for value in policy.get("third_party_base_prefixes", [])]
    platform_base_packages = {str(value).strip().lower() for value in policy.get("platform_base_packages", [])}
    platform_base_prefixes = [str(value).strip().lower() for value in policy.get("platform_base_prefixes", [])]
    resource_overlay_path_markers = [str(value).strip().replace("\\", "/").lower() for value in policy.get("resource_overlay_path_markers", [])]
    resource_overlay_package_markers = [str(value).strip().lower() for value in policy.get("resource_overlay_package_markers", [])]
    demo_package_markers = [str(value).strip().lower() for value in policy.get("demo_package_markers", [])]

    if any(marker and marker in normalized_path for marker in resource_overlay_path_markers) or any(
        marker and (marker in normalized_package or marker in normalized_name) for marker in resource_overlay_package_markers
    ):
        return {
            "classification": "resource_overlay",
            "excluded_from_review": True,
            "exclusion_reason": "APK overlay/resource-only de plataforma; se muestra como artefacto, pero se excluye del autoanálisis por bajo valor de revisión.",
            "reviewable": False,
        }

    if any(marker and (marker in normalized_package or marker in normalized_name or marker in normalized_label) for marker in demo_package_markers):
        return {
            "classification": "demo_or_sample",
            "excluded_from_review": True,
            "exclusion_reason": "APK demo/sample de plataforma o librería; se excluye del autoanálisis por ruido esperado.",
            "reviewable": False,
        }

    if normalized_package in platform_base_packages or any(normalized_package.startswith(prefix) for prefix in platform_base_prefixes):
        return {
            "classification": "platform_vendor_base",
            "excluded_from_review": True,
            "exclusion_reason": "APK base de vendor/plataforma; se muestra, pero se excluye del autoanálisis por defecto.",
            "reviewable": False,
        }

    if normalized_package in google_base_packages or any(normalized_package.startswith(prefix) for prefix in google_base_prefixes):
        return {
            "classification": "google_base",
            "excluded_from_review": True,
            "exclusion_reason": "APK base de infraestructura Google/GMS; se muestra pero se excluye de la lista reviewable por defecto.",
            "reviewable": False,
        }
    if normalized_package in aosp_core_packages or any(normalized_package.startswith(prefix) for prefix in aosp_core_prefixes):
        return {
            "classification": "aosp_core",
            "excluded_from_review": True,
            "exclusion_reason": "APK base de Android/AOSP; se muestra pero se excluye de la lista reviewable por defecto.",
            "reviewable": False,
        }
    if normalized_package in third_party_base_packages or any(
        normalized_package.startswith(prefix) for prefix in third_party_base_prefixes
    ):
        return {
            "classification": "third_party_base",
            "excluded_from_review": True,
            "exclusion_reason": "APK de tercero/plataforma comun; se muestra pero se excluye de la lista reviewable por defecto.",
            "reviewable": False,
        }
    return {
        "classification": "custom_or_oem",
        "excluded_from_review": False,
        "exclusion_reason": None,
        "reviewable": True,
    }


def _collect_apk_inventory(roots: list[Path], *, base_dir: Path | None = None) -> list[dict[str, Any]]:
    items = []
    policy = _load_embedded_apk_review_policy()
    for path in _find_suffix_files(roots, {".apk"}):
        metadata = _extract_apk_metadata(path)
        review_flags = _classify_embedded_apk(
            package_name=metadata.get("package_name"),
            apk_path=path,
            application_label=metadata.get("application_label"),
            policy=policy,
        )
        relative_path = None
        if base_dir is not None:
            try:
                relative_path = str(path.resolve().relative_to(base_dir.resolve()))
            except ValueError:
                relative_path = path.name
        items.append(
            {
                "path": str(path),
                "relative_path": relative_path or path.name,
                "name": path.name,
                "size": path.stat().st_size if path.exists() else 0,
                "package_name": metadata.get("package_name"),
                "application_label": metadata.get("application_label"),
                "source_partition": _infer_apk_source_partition(path),
                "metadata_source": metadata.get("metadata_source"),
                "classification": review_flags["classification"],
                "excluded_from_review": review_flags["excluded_from_review"],
                "exclusion_reason": review_flags["exclusion_reason"],
                "reviewable": review_flags["reviewable"],
            }
        )
    items.sort(key=lambda item: (str(item.get("classification") != "custom_or_oem"), str(item.get("package_name") or item["name"]), item["path"]))
    return items


def _collect_apex_inventory(roots: list[Path], *, base_dir: Path | None = None) -> list[dict[str, Any]]:
    items = []
    for path in _find_suffix_files(roots, {".apex"}):
        relative_path = _relative_inventory_path(path, base_dir=base_dir)
        items.append(
            {
                "path": str(path),
                "relative_path": relative_path or path.name,
                "name": path.name,
                "size": path.stat().st_size if path.exists() else 0,
                "source_partition": _infer_apk_source_partition(path),
            }
        )
    items.sort(key=lambda item: (item["name"], item["path"]))
    return items[:MAX_FIRMWARE_APEX]


def _relative_catalog_path(path_value: str | None, *, base_dir: Path | None) -> str | None:
    value = str(path_value or "").strip()
    if not value:
        return None
    if base_dir is None:
        return value if not Path(value).is_absolute() else None
    try:
        return str(Path(value).resolve().relative_to(base_dir.resolve()))
    except Exception:
        if not Path(value).is_absolute():
            return value
    return None


def _normalize_embedded_location_parts(relative_path: str | None) -> list[str]:
    parts = list(Path(str(relative_path or "")).parts)
    while parts[:2] in (["readable", "rootfs"], ["android-ota", "mnt"]):
        parts = parts[2:]
    if parts[:2] == ["readable", "rootfs-mounts"]:
        parts = parts[3:]
    if parts[:4] == ["script-results", "tool-outputs", "container-input"] and len(parts) > 4:
        return [parts[3], *parts[4:]]
    if len(parts) >= 2 and parts[0] in {"system", "vendor", "product", "odm", "oem"} and parts[1] == parts[0]:
        parts = [parts[0], *parts[2:]]
    return parts


def _derive_embedded_location_hint(relative_path: str | None) -> str | None:
    parts = _normalize_embedded_location_parts(relative_path)
    if not parts:
        return None
    if parts[0] in {"system", "vendor", "product", "system_ext", "odm", "oem", "data"} and len(parts) >= 2:
        return f"/{parts[0]}/{parts[1]}"
    return f"/{parts[0]}"


def _sort_embedded_artifact_catalog(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    kind_order = {"apk": 0, "elf": 1, "apex": 2, "package": 3}
    return sorted(
        items,
        key=lambda item: (
            0 if item.get("auto_review_eligible") else 1,
            kind_order.get(str(item.get("kind") or ""), 99),
            str(item.get("location_hint") or ""),
            str(item.get("name") or ""),
        ),
    )


def _embedded_elf_review_flags(relative_path: str, sample_path: str) -> dict[str, Any]:
    normalized_path = str(relative_path or sample_path or "").replace("\\", "/").lower()
    name = Path(normalized_path).name
    if name.endswith((".ko", ".oat", ".odex", ".vdex", ".art")):
        return {
            "auto_review_eligible": False,
            "manual_review_available": False,
            "reason": "Artefacto ELF/Android runtime de sistema; no se recomienda revisión individual.",
            "classification": "android_runtime_or_kernel_artifact",
        }
    if any(
        marker in normalized_path
        for marker in (
            "/system/framework/",
            "/system/lib/",
            "/system/lib64/",
            "/system_ext/lib/",
            "/system_ext/lib64/",
            "/vendor/lib/",
            "/vendor/lib64/",
            "/odm/lib/",
            "/odm/lib64/",
            "/product/lib/",
            "/product/lib64/",
            "/vendor_dlkm/",
            "/system_dlkm/",
        )
    ):
        return {
            "auto_review_eligible": False,
            "manual_review_available": False,
            "reason": "Librería o módulo base de plataforma; queda fuera del autoanálisis para reducir ruido.",
            "classification": "platform_library",
        }
    if any(
        marker in normalized_path
        for marker in (
            "/system/bin/",
            "/system_ext/bin/",
            "/vendor/bin/",
            "/product/bin/",
            "/odm/bin/",
            "/bin/",
            "/sbin/",
            "/usr/bin/",
            "/usr/sbin/",
            "/container-input/",
        )
    ):
        return {
            "auto_review_eligible": True,
            "manual_review_available": True,
            "reason": None,
            "classification": "",
        }
    interest_tokens = ("agent", "client", "daemon", "mqtt", "ota", "update", "telemetry", "analytics", "provision", "worker")
    eligible = any(token in name for token in interest_tokens)
    return {
        "auto_review_eligible": eligible,
        "manual_review_available": eligible,
        "reason": None if eligible else "ELF sin ubicación o nombre operativo claro; se oculta del lanzamiento individual por defecto.",
        "classification": "" if eligible else "low_signal_elf",
    }


def _build_embedded_artifact_catalog(report: dict[str, Any]) -> list[dict[str, Any]]:
    artifacts = report.get("artifacts") or {}
    base_dir_value = artifacts.get("persisted_dir") or artifacts.get("run_dir")
    base_dir = Path(str(base_dir_value)) if str(base_dir_value or "").strip() else None
    catalog: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _register(entry: dict[str, Any]) -> None:
        relative_path = str(entry.get("relative_path") or "").strip()
        if not relative_path:
            return
        key = (str(entry.get("source_artifact_kind") or entry.get("kind") or "artifact"), relative_path)
        if key in seen:
            return
        seen.add(key)
        entry["location_hint"] = _derive_embedded_location_hint(relative_path)
        catalog.append(entry)

    for item in report.get("apk_inventory", []) or []:
        if not isinstance(item, dict):
            continue
        relative_path = str(
            item.get("relative_path")
            or _relative_catalog_path(item.get("path"), base_dir=base_dir)
            or ""
        ).strip()
        if not relative_path:
            continue
        reviewable = bool(item.get("reviewable"))
        exclusion_reason = str(item.get("exclusion_reason") or "").strip() or None
        _register(
            {
                "kind": "apk",
                "type_label": "APK",
                "name": str(item.get("application_label") or item.get("name") or item.get("package_name") or "APK"),
                "path": str(item.get("path") or ""),
                "relative_path": relative_path,
                "size": int(item.get("size") or 0),
                "classification": str(item.get("classification") or ""),
                "source_partition": str(item.get("source_partition") or ""),
                "package_name": str(item.get("package_name") or ""),
                "application_label": str(item.get("application_label") or ""),
                "artifact_type": "apk",
                "artifact_type_hint": "apk",
                "source_artifact_kind": "embedded_apk",
                "manual_review_available": True,
                "manual_review_reason": None,
                "auto_review_eligible": reviewable,
                "auto_review_reason": None if reviewable else (exclusion_reason or "No entra al autoanálisis por política de sistema base."),
                "summary": str(item.get("package_name") or item.get("classification") or ""),
            }
        )

    raw_embedded_elfs = ((report.get("raw_results") or {}).get("embedded_elfs") or [])
    for item in raw_embedded_elfs:
        if not isinstance(item, dict):
            continue
        sample_path = str(item.get("sample_path") or "").strip()
        relative_path = str(_relative_catalog_path(sample_path, base_dir=base_dir) or "").strip()
        if not relative_path:
            continue
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        legibility = item.get("legibility") if isinstance(item.get("legibility"), dict) else {}
        summary = item.get("summary") if isinstance(item.get("summary"), dict) else {}
        descriptor_parts = [
            str(metadata.get("architecture") or ""),
            str(metadata.get("file_type") or ""),
            str(legibility.get("symbol_state") or legibility.get("strip_state") or ""),
        ]
        descriptor = " · ".join(part for part in descriptor_parts if part)
        review_flags = _embedded_elf_review_flags(relative_path, sample_path)
        _register(
            {
                "kind": "elf",
                "type_label": "ELF",
                "name": Path(relative_path).name,
                "path": sample_path,
                "relative_path": relative_path,
                "size": int(Path(sample_path).stat().st_size) if Path(sample_path).exists() else 0,
                "classification": str(review_flags.get("classification") or legibility.get("strip_state") or legibility.get("symbol_state") or ""),
                "artifact_type": "elf",
                "artifact_type_hint": "elf",
                "source_artifact_kind": "embedded_elf",
                "manual_review_available": bool(review_flags.get("manual_review_available")),
                "manual_review_reason": None if review_flags.get("manual_review_available") else str(review_flags.get("reason") or "No disponible para revisión individual."),
                "auto_review_eligible": bool(review_flags.get("auto_review_eligible")),
                "auto_review_reason": None if review_flags.get("auto_review_eligible") else str(review_flags.get("reason") or "No entra al autoanálisis por política de plataforma."),
                "summary": str(summary.get("note") or descriptor or ""),
            }
        )

    for item in report.get("apex_inventory", []) or []:
        if not isinstance(item, dict):
            continue
        relative_path = str(
            item.get("relative_path")
            or _relative_catalog_path(item.get("path"), base_dir=base_dir)
            or ""
        ).strip()
        if not relative_path:
            continue
        _register(
            {
                "kind": "apex",
                "type_label": "APEX",
                "name": str(item.get("name") or Path(relative_path).name),
                "path": str(item.get("path") or ""),
                "relative_path": relative_path,
                "size": int(item.get("size") or 0),
                "classification": "android_system_package",
                "source_partition": str(item.get("source_partition") or ""),
                "artifact_type": "firmware",
                "artifact_type_hint": "firmware",
                "source_artifact_kind": "embedded_apex",
                "manual_review_available": True,
                "manual_review_reason": None,
                "auto_review_eligible": False,
                "auto_review_reason": "No se autoanaliza por defecto; queda disponible para revisión manual.",
                "summary": "Paquete de sistema Android APEX",
            }
        )

    return _sort_embedded_artifact_catalog(catalog)


def _extract_ota_apks(
    apk_items: list[dict[str, Any]],
    *,
    run_dir: Path,
    scan_errors: list[str],
) -> tuple[list[dict[str, Any]], list[Path]]:
    extracted_roots: list[Path] = []
    outputs: list[dict[str, Any]] = []
    for index, item in enumerate(apk_items[:MAX_FIRMWARE_APKS]):
        apk_path = Path(str(item["path"]))
        output_dir = run_dir / "jadx-apks" / f"{index:02d}-{_sanitize_artifact_name(apk_path.stem, fallback='apk')}"
        command = [_tool_command("jadx"), "-d", str(output_dir), str(apk_path)]
        result = _run_optional_tool("jadx", command, timeout=FIRMWARE_OTA_TIMEOUT_SECONDS)
        _append_scan_error(scan_errors, f"jadx[{apk_path.name}]", result)
        outputs.append(
            {
                "apk_path": str(apk_path),
                "output_dir": str(output_dir),
                "result": result,
                "status": "success" if result.get("ok") else ("skipped" if result.get("skipped") else "failed"),
            }
        )
        if output_dir.exists():
            extracted_roots.append(output_dir)
    return outputs, extracted_roots


def _extract_apex_archives(
    apex_items: list[dict[str, Any]],
    *,
    run_dir: Path,
    scan_errors: list[str],
) -> tuple[list[dict[str, Any]], list[Path]]:
    extracted_roots: list[Path] = []
    outputs: list[dict[str, Any]] = []
    for index, item in enumerate(apex_items[:MAX_FIRMWARE_APEX]):
        apex_path = Path(str(item["path"]))
        output_dir = run_dir / "apex" / f"{index:02d}-{_sanitize_artifact_name(apex_path.stem, fallback='apex')}"
        output_dir.mkdir(parents=True, exist_ok=True)
        command = [_tool_command("unzip"), "-o", str(apex_path), "-d", str(output_dir)]
        result = _run_optional_tool("unzip", command, timeout=600)
        _append_scan_error(scan_errors, f"unzip[{apex_path.name}]", result)
        outputs.append(
            {
                "apex_path": str(apex_path),
                "output_dir": str(output_dir),
                "result": result,
                "status": "success" if result.get("ok") else ("skipped" if result.get("skipped") else "failed"),
            }
        )
        if output_dir.exists() and any(output_dir.iterdir()):
            extracted_roots.append(output_dir)
    return outputs, extracted_roots


def _classify_pkcs12_probe_result(result: dict[str, Any]) -> tuple[str, str | None]:
    if result.get("ok"):
        return "success", None
    if result.get("skipped"):
        return "skipped", None
    combined = f"{result.get('stdout', '')}\n{result.get('stderr', '')}".lower()
    if "invalid password?" in combined or "mac verify error" in combined:
        return "blocked_by_missing_material", "No se pudo abrir el PKCS#12 sin passphrase valida."
    if "asn1_get_object" in combined or "unable to load pkcs12 object" in combined or "header too long" in combined:
        return "not_parseable", "El archivo sensible se detecto, pero no pudo parsearse como PKCS#12 valido."
    return "failed", None


def _maybe_collect_pkcs12_details(
    inventory: list[dict[str, Any]],
    *,
    run_dir: Path,
    scan_errors: list[str],
) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for item in inventory:
        if Path(str(item["path"])).suffix.lower() not in {".p12", ".pfx"}:
            continue
        path = Path(str(item["path"]))
        output_path = run_dir / "cert-keystores" / f"{_sanitize_artifact_name(path.stem, fallback='pkcs12')}.txt"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        command = [
            _tool_command("openssl"),
            "pkcs12",
            "-in",
            str(path),
            "-info",
            "-noout",
            "-passin",
            "pass:",
        ]
        result = _run_optional_tool("openssl", command, timeout=120)
        if result.get("stdout") or result.get("stderr"):
            output_path.write_text(
                f"{result.get('stdout', '')}\n{result.get('stderr', '')}".strip() + "\n",
                encoding="utf-8",
            )
        status, note = _classify_pkcs12_probe_result(result)
        if status == "failed":
            _append_scan_error(scan_errors, f"openssl_pkcs12[{path.name}]", result)
        details.append(
            {
                "path": str(path),
                "output": str(output_path),
                "status": status,
                "result": result,
                "note": note,
            }
        )
    return details


def _run_syft_grype(
    *,
    scan_root: Path | None,
    run_dir: Path,
    scan_errors: list[str],
) -> dict[str, Any]:
    sbom: dict[str, Any] = {"syft": None, "grype": None}
    if not scan_root or not scan_root.exists():
        return sbom

    syft_output = run_dir / "findings" / "sbom_spdx.json"
    syft_output.parent.mkdir(parents=True, exist_ok=True)
    syft_command = [_tool_command("syft"), f"dir:{scan_root}", "-o", "spdx-json"]
    syft_result = _run_optional_tool("syft", syft_command, timeout=FIRMWARE_SBOM_TIMEOUT_SECONDS)
    if syft_result.get("stdout"):
        syft_output.write_text(str(syft_result["stdout"]), encoding="utf-8")
    _append_scan_error(scan_errors, "syft", syft_result)
    sbom["syft"] = {
        "output": str(syft_output),
        "status": "success" if syft_result.get("ok") else ("skipped" if syft_result.get("skipped") else "failed"),
        "result": syft_result,
    }

    grype_output = run_dir / "findings" / "grype_rootfs.json"
    grype_command = [_tool_command("grype"), f"dir:{scan_root}", "-o", "json"]
    grype_result = _run_optional_tool("grype", grype_command, timeout=FIRMWARE_SBOM_TIMEOUT_SECONDS)
    if grype_result.get("stdout"):
        grype_output.write_text(str(grype_result["stdout"]), encoding="utf-8")
    _append_scan_error(scan_errors, "grype", grype_result)
    sbom["grype"] = {
        "output": str(grype_output),
        "status": "success" if grype_result.get("ok") else ("skipped" if grype_result.get("skipped") else "failed"),
        "result": grype_result,
    }
    return sbom


def _baseline_router_blob_scan(
    *,
    scan_roots: list[Path],
    run_dir: Path,
) -> dict[str, Any]:
    text_findings = _extract_text_tree_findings(
        scan_roots,
        source="regex_static",
        include_ips=True,
        allow_extensionless=True,
        extra_extensions=FIRMWARE_TEXT_EXTENSIONS,
    )
    embedded_elf_files, embedded_elf_results, elf_errors = _run_embedded_elf_pass(scan_roots, run_dir)
    merged = _aggregate_firmware_findings(text_findings=text_findings, embedded_elf_results=embedded_elf_results)
    return {
        "text_findings": text_findings,
        "embedded_elf_files": embedded_elf_files,
        "embedded_elf_results": embedded_elf_results,
        "findings": merged,
        "scan_errors": elf_errors,
    }

def _run_firmware_baseline(blob: Path, run_dir: Path, *, prepared: dict[str, Any] | None = None) -> dict[str, Any]:
    prepared = prepared or _prepare_firmware_inputs(blob, run_dir)
    extract_root = run_dir / "extract"
    extract_root.mkdir(parents=True, exist_ok=True)
    unblob_runs: list[dict[str, Any]] = []
    extract_roots: list[Path] = []
    for index, target in enumerate(prepared["input_files"]):
        safe_name = _sanitize_artifact_name(target.stem or target.name or f"blob-{index}", fallback=f"blob-{index}")
        target_extract = extract_root / f"{index:02d}-{safe_name}"
        target_report = run_dir / f"unblob-{index:02d}-{safe_name}.json"
        result = _run(
            [
                "unblob",
                "-e",
                str(target_extract),
                "--report",
                str(target_report),
                str(target),
            ],
            timeout=3600,
        )
        unblob_runs.append(
            {
                "input": str(target),
                "extract_dir": str(target_extract),
                "report": str(target_report),
                "report_json": _safe_json_load(target_report),
                **result,
            }
        )
        if target_extract.exists():
            extract_roots.append(target_extract)

    return {
        "prepared": prepared,
        "extract_roots": extract_roots,
        "unblob_runs": unblob_runs,
    }


def _analyze_android_ota_ab(
    *,
    blob: Path,
    baseline: dict[str, Any],
    run_dir: Path,
    scan_errors: list[str],
    methodology_steps: list[dict[str, Any]],
) -> dict[str, Any]:
    prepared = baseline["prepared"]
    source_root = prepared["source_root"]
    initial_roots = [source_root, *baseline["extract_roots"]]
    metadata_path = _find_relative_marker(initial_roots, "META-INF/com/android/metadata")
    payload_properties_candidates = _find_named_files(initial_roots, {"payload_properties.txt"})
    payload_bin_candidates = _find_named_files(initial_roots, {"payload.bin"})

    metadata = _read_kv_file(metadata_path) if metadata_path else {}
    payload_properties = _read_kv_file(payload_properties_candidates[0]) if payload_properties_candidates else {}
    if metadata_path:
        _record_methodology_step(
            methodology_steps,
            phase="classification",
            title="Parse OTA metadata",
            status="success",
            reason="Se encontro META-INF/com/android/metadata y se parsearon campos clave del OTA Android A/B.",
            artifacts=[str(metadata_path)],
            details=metadata,
        )
    if payload_properties_candidates:
        _record_methodology_step(
            methodology_steps,
            phase="classification",
            title="Parse payload_properties",
            status="success",
            reason="Se encontro payload_properties.txt para caracterizar el update_engine payload.",
            artifacts=[str(payload_properties_candidates[0])],
            details=payload_properties,
        )

    ota_dir = run_dir / "android-ota"
    payload_out = ota_dir / "payload"
    parts_dir = ota_dir / "parts"
    raw_dir = ota_dir / "raw"
    mnt_dir = ota_dir / "mnt"
    boot_dir = ota_dir / "boot"
    payload_out.mkdir(parents=True, exist_ok=True)
    parts_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)
    mnt_dir.mkdir(parents=True, exist_ok=True)
    boot_dir.mkdir(parents=True, exist_ok=True)

    payload_dump = {
        "status": "not_attempted",
        "result": None,
        "payload_bin": str(payload_bin_candidates[0]) if payload_bin_candidates else None,
        "output_dir": str(payload_out),
    }
    if payload_bin_candidates:
        payload_bin = payload_bin_candidates[0]
        command = [_tool_command("payload-dumper-go"), "-o", str(payload_out), str(payload_bin)]
        payload_dump["result"] = _run_optional_tool(
            "payload-dumper-go",
            command,
            timeout=FIRMWARE_OTA_TIMEOUT_SECONDS,
        )
        payload_dump["status"] = (
            "success"
            if payload_dump["result"].get("ok")
            else ("skipped" if payload_dump["result"].get("skipped") else "failed")
        )
        _append_scan_error(scan_errors, "payload-dumper-go", payload_dump["result"])
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Extraer particiones OTA",
            status=payload_dump["status"],
            reason=(
                "Se intento extraer payload.bin con payload-dumper-go."
                if payload_bin_candidates
                else "No habia payload.bin para extraer."
            ),
            artifacts=[str(payload_bin), str(payload_out)],
        )

    extracted_images = sorted(path for path in payload_out.glob("*.img") if path.is_file())
    for image in extracted_images:
        destination = parts_dir / image.name
        if not destination.exists():
            shutil.copy2(image, destination)
    for image in _find_suffix_files(initial_roots, {".img"}):
        destination = parts_dir / image.name
        if not destination.exists():
            shutil.copy2(image, destination)

    partition_inventory: list[dict[str, Any]] = []
    raw_images: list[Path] = []
    for image in sorted(path for path in parts_dir.glob("*.img") if path.is_file()):
        raw_target = raw_dir / f"{image.stem}.raw.img"
        simg_result = _run_optional_tool(
            "simg2img",
            [_tool_command("simg2img"), str(image), str(raw_target)],
            timeout=300,
        )
        if simg_result.get("ok"):
            raw_image = raw_target
            normalize_status = "success"
        else:
            raw_image = raw_target
            shutil.copy2(image, raw_image)
            normalize_status = "fallback_copy" if not simg_result.get("skipped") else "skipped"
        partition_info = _collect_partition_file_info(image)
        raw_info = _collect_partition_file_info(raw_image)
        partition_inventory.append(
            {
                "name": image.name,
                "path": str(image),
                "size": partition_info["size"],
                "file_info": partition_info["file_info"],
                "raw_path": str(raw_image),
                "raw_file_info": raw_info["file_info"],
                "normalize_status": normalize_status,
            }
        )
        raw_images.append(raw_image)
    if partition_inventory:
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Inventario de particiones",
            status="success",
            reason="Se inventariaron las imagenes extraidas del OTA y se intentaron normalizar a RAW.",
            artifacts=[str(parts_dir), str(raw_dir)],
            details={"partitions": len(partition_inventory)},
        )

    filesystem_inventory: list[dict[str, Any]] = []
    extracted_partition_roots: list[Path] = []
    for raw_image in raw_images:
        partition_name = raw_image.name.replace(".raw.img", "")
        partition_extract = mnt_dir / partition_name
        fs_result = _extract_partition_root(raw_image, output_dir=partition_extract, scan_errors=scan_errors)
        filesystem_inventory.append(fs_result)
        if partition_extract.exists() and any(partition_extract.iterdir()):
            extracted_partition_roots.append(partition_extract)
    if filesystem_inventory:
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Extraccion de file systems",
            status="success" if any(item["status"] == "success" for item in filesystem_inventory) else "partial_success",
            reason="Se intentaron extraer particiones EROFS/ext* y se conservaron las que quedaron accesibles.",
            artifacts=[str(mnt_dir)],
            details={"filesystems": len(filesystem_inventory)},
        )

    boot_artifacts: list[dict[str, Any]] = []
    for image in sorted(path for path in parts_dir.glob("*.img") if path.name in FIRMWARE_BOOT_IMAGE_NAMES):
        output_dir = boot_dir / image.stem
        output_dir.mkdir(parents=True, exist_ok=True)
        command = [
            _tool_command("unpack_bootimg.py"),
            "--boot_img",
            str(image),
            "--out",
            str(output_dir),
        ]
        result = _run_optional_tool("unpack_bootimg.py", command, timeout=600)
        _append_scan_error(scan_errors, f"unpack_bootimg[{image.name}]", result)
        extracted_dirs: list[str] = []
        for ramdisk in sorted(output_dir.rglob("*ramdisk*")):
            if not ramdisk.is_file():
                continue
            cpio_path = ramdisk.with_suffix(ramdisk.suffix + ".cpio")
            lz4_result = _run_optional_tool("lz4", [_tool_command("lz4"), "-d", str(ramdisk), str(cpio_path)], timeout=120)
            if not lz4_result.get("ok"):
                continue
            extract_dir = output_dir / f"{ramdisk.stem}_root"
            extract_dir.mkdir(parents=True, exist_ok=True)
            cpio_result = _run_optional_tool(
                "cpio",
                ["/bin/sh", "-lc", f'"{_tool_command("cpio")}" -idm < "{cpio_path}"'],
                cwd=extract_dir,
                timeout=120,
            )
            if cpio_result.get("ok"):
                extracted_dirs.append(str(extract_dir))
        boot_artifacts.append(
            {
                "image": str(image),
                "output_dir": str(output_dir),
                "status": "success" if result.get("ok") else ("skipped" if result.get("skipped") else "failed"),
                "unpack_result": result,
                "ramdisk_roots": extracted_dirs,
            }
        )
    if boot_artifacts:
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Boot / ramdisk",
            status="success" if any(item["status"] == "success" for item in boot_artifacts) else "partial_success",
            reason="Se intentaron desempaquetar boot/init_boot/vendor_boot para revisar ramdisk y politicas de arranque.",
            artifacts=[str(boot_dir)],
            details={"boot_images": len(boot_artifacts)},
        )

    boot_scan_roots = [Path(item["output_dir"]) for item in boot_artifacts if item.get("output_dir")]
    ota_scan_roots = [*extracted_partition_roots, *boot_scan_roots]
    apk_inventory = _collect_apk_inventory(extracted_partition_roots, base_dir=run_dir)
    apex_inventory = _collect_apex_inventory(extracted_partition_roots, base_dir=run_dir)
    apex_extractions, apex_scan_roots = _extract_apex_archives(apex_inventory, run_dir=ota_dir, scan_errors=scan_errors)
    cert_keystore_inventory = _collect_cert_keystore_inventory(extracted_partition_roots)
    pkcs12_details = _maybe_collect_pkcs12_details(cert_keystore_inventory, run_dir=ota_dir, scan_errors=scan_errors)
    all_scan_roots = [*ota_scan_roots, *apex_scan_roots]
    text_findings = _extract_text_tree_findings(
        all_scan_roots,
        source="regex_static",
        include_ips=True,
        allow_extensionless=True,
        extra_extensions=FIRMWARE_TEXT_EXTENSIONS | TEXT_EXTENSIONS,
    )
    embedded_elf_files, embedded_elf_results, elf_errors = _run_embedded_elf_pass(all_scan_roots, ota_dir)
    scan_errors.extend(elf_errors)
    sbom = _run_syft_grype(
        scan_root=extracted_partition_roots[0] if extracted_partition_roots else None,
        run_dir=ota_dir,
        scan_errors=scan_errors,
    )

    avb_artifacts: list[dict[str, Any]] = []
    for image in sorted(path for path in parts_dir.glob("*.img") if "vbmeta" in path.name.lower()):
        output_path = ota_dir / "findings" / f"avb_{image.stem}.txt"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        command = [_tool_command("avbtool"), "info_image", "--image", str(image)]
        result = _run_optional_tool("avbtool", command, timeout=120)
        if result.get("stdout"):
            output_path.write_text(str(result["stdout"]), encoding="utf-8")
        _append_scan_error(scan_errors, f"avbtool[{image.name}]", result)
        avb_artifacts.append(
            {
                "image": str(image),
                "output": str(output_path),
                "status": "success" if result.get("ok") else ("skipped" if result.get("skipped") else "failed"),
                "result": result,
            }
        )

    merged_findings = _aggregate_firmware_findings(text_findings=text_findings, embedded_elf_results=embedded_elf_results)
    active_validations: list[dict[str, Any]] = []
    if apk_inventory:
        reviewable_count = len([item for item in apk_inventory if item.get("reviewable")])
        excluded_count = len([item for item in apk_inventory if item.get("excluded_from_review")])
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Inventario de APKs",
            status="success",
            reason=(
                "Se recolectaron APKs del rootfs y se extrajo metadata basica para clasificar cuales conviene revisar manualmente. "
                "La revision profunda se lanza como job hijo bajo demanda."
            ),
            artifacts=[str(mnt_dir)],
            details={"apk_count": len(apk_inventory), "reviewable": reviewable_count, "excluded": excluded_count},
        )
    if apex_inventory:
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Inventario de APEX",
            status="success" if apex_extractions else "partial_success",
            reason="Se detectaron modulos APEX y se intento extraerlos para revisar configuraciones y artefactos sensibles.",
            artifacts=[str(ota_dir / "apex")],
            details={"apex_count": len(apex_inventory)},
        )
    return {
        "scan_roots": all_scan_roots,
        "findings": merged_findings,
        "embedded_elf_files": embedded_elf_files,
        "embedded_elf_results": embedded_elf_results,
        "partition_inventory": partition_inventory,
        "filesystem_inventory": filesystem_inventory,
        "boot_artifacts": boot_artifacts,
        "apk_inventory": apk_inventory,
        "apk_decompilations": [],
        "apex_inventory": apex_inventory,
        "apex_extractions": apex_extractions,
        "cert_keystore_inventory": cert_keystore_inventory,
        "pkcs12_details": pkcs12_details,
        "sbom": sbom,
        "active_validations": active_validations,
        "ota_metadata": metadata,
        "payload_properties": payload_properties,
        "payload_dump": payload_dump,
        "avb_artifacts": avb_artifacts,
    }


def _analyze_router_ont_linux(
    *,
    blob: Path,
    baseline: dict[str, Any],
    run_dir: Path,
    scan_errors: list[str],
    methodology_steps: list[dict[str, Any]],
) -> dict[str, Any]:
    source_root = baseline["prepared"]["source_root"]
    scan_roots = [source_root, *baseline["extract_roots"]]
    binwalk_dir = run_dir / "binwalk"
    binwalk_result = {"status": "not_attempted", "result": None, "output_dir": str(binwalk_dir)}
    extracted_files = sum(len(list(root.rglob("*"))) for root in baseline["extract_roots"] if root.exists())
    if extracted_files < 20 or not baseline["extract_roots"]:
        command = [
            _tool_command("binwalk"),
            "--extract",
            "--matryoshka",
            "--directory",
            str(binwalk_dir),
            str(blob),
        ]
        binwalk_result["result"] = _run_optional_tool("binwalk", command, timeout=FIRMWARE_OTA_TIMEOUT_SECONDS)
        binwalk_result["status"] = (
            "success"
            if binwalk_result["result"].get("ok")
            else ("skipped" if binwalk_result["result"].get("skipped") else "failed")
        )
        _append_scan_error(scan_errors, "binwalk", binwalk_result["result"])
        if binwalk_dir.exists():
            scan_roots.append(binwalk_dir)
        _record_methodology_step(
            methodology_steps,
            phase="analysis",
            title="Complemento binwalk",
            status=binwalk_result["status"],
            reason="Se activo binwalk porque unblob extrajo poco contenido o el blob parecia monolitico.",
            artifacts=[str(binwalk_dir)],
        )

    baseline_pass = _baseline_router_blob_scan(scan_roots=scan_roots, run_dir=run_dir)
    scan_errors.extend(baseline_pass["scan_errors"])
    cert_keystore_inventory = _collect_cert_keystore_inventory(scan_roots)
    pkcs12_details = _maybe_collect_pkcs12_details(cert_keystore_inventory, run_dir=run_dir, scan_errors=scan_errors)
    active_validations: list[dict[str, Any]] = []
    _record_methodology_step(
        methodology_steps,
        phase="analysis",
        title="Extraccion y triage Linux embebido",
        status="success",
        reason="Se combinaron unblob/binwalk, texto/config, credenciales y ELF embebidos para router/ONT Linux.",
        artifacts=[str(run_dir)],
        details={
            "embedded_elfs": len(baseline_pass["embedded_elf_results"]),
            "cert_keystores": len(cert_keystore_inventory),
        },
    )
    return {
        "scan_roots": scan_roots,
        "findings": baseline_pass["findings"],
        "embedded_elf_files": baseline_pass["embedded_elf_files"],
        "embedded_elf_results": baseline_pass["embedded_elf_results"],
        "partition_inventory": [],
        "filesystem_inventory": [],
        "boot_artifacts": [],
        "apk_inventory": [],
        "apk_decompilations": [],
        "apex_inventory": [],
        "apex_extractions": [],
        "cert_keystore_inventory": cert_keystore_inventory,
        "pkcs12_details": pkcs12_details,
        "sbom": {"syft": None, "grype": None},
        "active_validations": active_validations,
        "ota_metadata": {},
        "payload_properties": {},
        "payload_dump": None,
        "avb_artifacts": [],
        "binwalk": binwalk_result,
    }


def _analyze_packaged_agent(
    *,
    baseline: dict[str, Any],
    run_dir: Path,
    scan_errors: list[str],
    methodology_steps: list[dict[str, Any]],
) -> dict[str, Any]:
    source_root = baseline["prepared"]["source_root"]
    scan_roots = [source_root]
    baseline_pass = _baseline_router_blob_scan(scan_roots=scan_roots, run_dir=run_dir)
    scan_errors.extend(baseline_pass["scan_errors"])
    cert_keystore_inventory = _collect_cert_keystore_inventory(scan_roots)
    pkcs12_details = _maybe_collect_pkcs12_details(cert_keystore_inventory, run_dir=run_dir, scan_errors=scan_errors)
    libs = [str(path) for path in _find_suffix_files(scan_roots, {".so"})[:64]]
    _record_methodology_step(
        methodology_steps,
        phase="analysis",
        title="Paquete de agentes",
        status="success",
        reason="Se trato el contenedor como paquete de agentes/binarios, sin asumir particiones ni rootfs de firmware completo.",
        artifacts=[str(source_root)],
        details={"shared_objects": len(libs), "embedded_elfs": len(baseline_pass["embedded_elf_results"])},
    )
    return {
        "scan_roots": scan_roots,
        "findings": baseline_pass["findings"],
        "embedded_elf_files": baseline_pass["embedded_elf_files"],
        "embedded_elf_results": baseline_pass["embedded_elf_results"],
        "partition_inventory": [],
        "filesystem_inventory": [],
        "boot_artifacts": [],
        "apk_inventory": [],
        "apk_decompilations": [],
        "apex_inventory": [],
        "apex_extractions": [],
        "cert_keystore_inventory": cert_keystore_inventory,
        "pkcs12_details": pkcs12_details,
        "sbom": {"syft": None, "grype": None},
        "active_validations": [],
        "ota_metadata": {},
        "payload_properties": {},
        "payload_dump": None,
        "avb_artifacts": [],
        "shared_objects": libs,
    }


def _analyze_generic_blob(
    *,
    blob: Path,
    baseline: dict[str, Any],
    run_dir: Path,
    scan_errors: list[str],
    methodology_steps: list[dict[str, Any]],
) -> dict[str, Any]:
    source_root = baseline["prepared"]["source_root"]
    scan_roots = [source_root, *baseline["extract_roots"]]
    binwalk_dir = run_dir / "binwalk"
    binwalk_result = {"status": "not_attempted", "result": None, "output_dir": str(binwalk_dir)}
    command = [
        _tool_command("binwalk"),
        "--extract",
        "--matryoshka",
        "--directory",
        str(binwalk_dir),
        str(blob),
    ]
    binwalk_result["result"] = _run_optional_tool("binwalk", command, timeout=FIRMWARE_OTA_TIMEOUT_SECONDS)
    binwalk_result["status"] = (
        "success"
        if binwalk_result["result"].get("ok")
        else ("skipped" if binwalk_result["result"].get("skipped") else "failed")
    )
    _append_scan_error(scan_errors, "binwalk", binwalk_result["result"])
    if binwalk_dir.exists():
        scan_roots.append(binwalk_dir)
    baseline_pass = _baseline_router_blob_scan(scan_roots=scan_roots, run_dir=run_dir)
    scan_errors.extend(baseline_pass["scan_errors"])
    _record_methodology_step(
        methodology_steps,
        phase="analysis",
        title="Baseline generico",
        status="success",
        reason="Se aplico baseline conservador con unblob/binwalk, IOC textuales y binarios embebidos.",
        artifacts=[str(run_dir)],
        details={"embedded_elfs": len(baseline_pass["embedded_elf_results"])},
    )
    return {
        "scan_roots": scan_roots,
        "findings": baseline_pass["findings"],
        "embedded_elf_files": baseline_pass["embedded_elf_files"],
        "embedded_elf_results": baseline_pass["embedded_elf_results"],
        "partition_inventory": [],
        "filesystem_inventory": [],
        "boot_artifacts": [],
        "apk_inventory": [],
        "apk_decompilations": [],
        "apex_inventory": [],
        "apex_extractions": [],
        "cert_keystore_inventory": _collect_cert_keystore_inventory(scan_roots),
        "pkcs12_details": [],
        "sbom": {"syft": None, "grype": None},
        "active_validations": [],
        "ota_metadata": {},
        "payload_properties": {},
        "payload_dump": None,
        "avb_artifacts": [],
        "binwalk": binwalk_result,
    }


def _is_elf_file(path: Path) -> bool:
    try:
        return path.is_file() and path.read_bytes()[:4] == b"\x7fELF"
    except Exception:
        return False


def _find_embedded_elf_files(roots: list[Path], *, limit: int = MAX_FIRMWARE_EMBEDDED_ELFS) -> list[Path]:
    candidates: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if path in seen or not _is_elf_file(path):
                continue
            seen.add(path)
            candidates.append(path)
    candidates.sort(key=lambda path: path.stat().st_size if path.exists() else 0, reverse=True)
    return candidates[:limit]


def _extract_app_identity(jadx_dir: Path, apkleaks_json: dict[str, Any] | list[Any] | None) -> dict[str, Any]:
    app_id = None
    app_name = None
    capacitor_config = jadx_dir / "resources" / "assets" / "capacitor.config.json"
    if capacitor_config.exists():
        config = _safe_json_load(capacitor_config)
        if isinstance(config, dict):
            app_id = config.get("appId")
            app_name = config.get("appName")

    package = None
    if isinstance(apkleaks_json, dict):
        package = apkleaks_json.get("package")

    return {
        "package": package or app_id,
        "app_name": app_name,
    }


def _select_apk_scan_roots(
    jadx_dir: Path,
    apktool_dir: Path,
    package_name: str | None,
) -> list[Path]:
    roots: list[Path] = []

    def add(path: Path) -> None:
        if path.exists() and path not in roots:
            roots.append(path)

    add(jadx_dir / "resources" / "assets")
    add(jadx_dir / "resources" / "res")
    add(jadx_dir / "resources" / "res" / "values")
    add(apktool_dir / "assets")
    add(apktool_dir / "res" / "values")
    add(apktool_dir / "res" / "xml")
    add(apktool_dir / "AndroidManifest.xml")

    if package_name:
        package_path = Path(*package_name.split("."))
        add(jadx_dir / "sources" / package_path)
        for smali_dir in apktool_dir.glob("smali*"):
            add(smali_dir / package_path)

    if not any("sources" in path.parts for path in roots):
        add(jadx_dir / "sources")
    if not any(any(part.startswith("smali") for part in path.parts) for path in roots):
        for smali_dir in apktool_dir.glob("smali*"):
            add(smali_dir)

    return roots


def _write_include_paths_file(run_dir: Path) -> Path:
    include_file = run_dir / "trufflehog-include-paths.txt"
    include_file.write_text(
        "\n".join(
            [
                r".*AndroidManifest\.xml$",
                r".*\.css$",
                r".*\.html$",
                r".*\.java$",
                r".*\.js$",
                r".*\.json$",
                r".*\.properties$",
                r".*\.smali$",
                r".*\.txt$",
                r".*\.xml$",
                r".*\.yml$",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return include_file


def _run_apk_baseline(apk: Path, run_dir: Path) -> dict[str, Any]:
    apkleaks_report = run_dir / "apkleaks.json"
    jadx_dir = run_dir / "jadx"
    apktool_dir = run_dir / "apktool"
    jadx_result = _run_jadx_with_recovery(apk, run_dir, jadx_dir)
    results = {
        "apkleaks": _run(
            ["apkleaks", "-f", str(apk), "--json", "-o", str(apkleaks_report)],
            timeout=600,
        ),
        "jadx": jadx_result,
        "apktool": _run(["apktool", "d", "-f", "-o", str(apktool_dir), str(apk)], timeout=900),
    }
    grep_results = _run(
        [
            "rg",
            "-n",
            "http|https|api|token|secret|github.com|gitlab.com|bitbucket.org",
            str(jadx_dir),
            str(apktool_dir),
        ],
        timeout=180,
    )
    return {
        "results": results,
        "apkleaks_report": apkleaks_report,
        "apkleaks_json": _safe_json_load(apkleaks_report),
        "jadx_dir": jadx_dir,
        "apktool_dir": apktool_dir,
        "grep_results": grep_results,
        "warnings": list(jadx_result.get("warnings") or []),
        "diagnostics": {
            "jadx": jadx_result.get("jadx_diagnostics") or {},
        },
    }


def _run_mobsf_lane(
    apk: Path,
    run_dir: Path,
    *,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    lane = run_mobsf_static_analysis(apk, run_dir)
    report_json = lane.get("report_json") if isinstance(lane.get("report_json"), dict) else {}
    text_findings = _extract_mobsf_text_findings(report_json, source="mobsf")
    vulnerabilities = _extract_mobsf_vulnerabilities(
        report_json,
        manifest_path=manifest_path,
        apk_path=apk,
    )
    lane["findings"] = {
        "domains": sorted(text_findings["domains"], key=_finding_priority),
        "urls": sorted(text_findings["urls"], key=_finding_priority),
        "repo_urls": sorted(text_findings["repo_urls"], key=_finding_priority),
        "api_endpoints": sorted(text_findings["api_endpoints"], key=_finding_priority),
        "candidate_secrets": _merge_candidate_secret_findings(text_findings["candidate_secrets"]),
        "decoded_hits": [],
        "vulnerabilities": _merge_vulnerability_findings(vulnerabilities),
    }
    lane["summary"] = {
        "domains_count": len(lane["findings"]["domains"]),
        "urls_count": len(lane["findings"]["urls"]),
        "repo_urls_count": len(lane["findings"]["repo_urls"]),
        "api_endpoints_count": len(lane["findings"]["api_endpoints"]),
        "candidate_secrets_count": len(lane["findings"]["candidate_secrets"]),
        "decoded_hits_count": 0,
        "vulnerabilities_count": len(lane["findings"]["vulnerabilities"]),
        "vulnerabilities_by_severity": {
            "high": sum(1 for item in lane["findings"]["vulnerabilities"] if item.get("severity") == "high"),
            "medium": sum(1 for item in lane["findings"]["vulnerabilities"] if item.get("severity") == "medium"),
            "low": sum(1 for item in lane["findings"]["vulnerabilities"] if item.get("severity") == "low"),
        },
        "mobsf_findings_count": (
            len(lane["findings"]["domains"])
            + len(lane["findings"]["urls"])
            + len(lane["findings"]["repo_urls"])
            + len(lane["findings"]["api_endpoints"])
            + len(lane["findings"]["candidate_secrets"])
            + len(lane["findings"]["vulnerabilities"])
        ),
    }
    return lane


def _skipped_mobsf_lane(reason: str = "disabled_by_job_runtime") -> dict[str, Any]:
    return {
        "ok": True,
        "backend": {"mode": "disabled"},
        "artifacts": {},
        "raw_results": {"status": "skipped", "reason": reason},
        "errors": [],
        "findings": {
            "domains": [],
            "urls": [],
            "repo_urls": [],
            "endpoints": [],
            "api_endpoints": [],
            "candidate_secrets": [],
            "decoded_hits": [],
            "vulnerabilities": [],
        },
        "summary": {
            "domains_count": 0,
            "urls_count": 0,
            "repo_urls_count": 0,
            "api_endpoints_count": 0,
            "candidate_secrets_count": 0,
            "decoded_hits_count": 0,
            "vulnerabilities_count": 0,
            "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
            "mobsf_findings_count": 0,
        },
    }


@mcp.tool()
def tool_healthcheck(include_system_tools: bool = True) -> dict[str, Any]:
    """Validate that scanner tools are available from PATH."""
    local = {name: _check_tool(name, probe) for name, probe in LOCAL_TOOL_PROBES.items()}
    system = {}
    if include_system_tools:
        system = {name: _check_tool(name, probe) for name, probe in SYSTEM_TOOL_PROBES.items()}
    mobsf = mobsf_healthcheck_data(allow_start=False)
    scanner_config = load_scanner_config()
    ok = all(item["available"] for item in local.values())
    if include_system_tools:
        ok = ok and all(item["available"] for item in system.values())
    ok = ok and mobsf["ok"] and scanner_config["ok"]
    return {
        "ok": ok,
        "local_tools": local,
        "system_tools": system,
        "mobsf": mobsf,
        "scanner_config": scanner_config,
    }


@mcp.tool()
def mobsf_healthcheck() -> dict[str, Any]:
    """Validate MobSF configuration and reachability without executing a scan."""
    return mobsf_healthcheck_data(allow_start=False)


@mcp.tool()
def mobsf_static_analysis(apk_path: str, project_name: str) -> dict[str, Any]:
    """Run MobSF static analysis only for an APK using the local config file."""
    try:
        project_name = _require_project_name(project_name)
        apk = _resolve_file(apk_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(apk, "mobsf_static_analysis", scanner_config)
        run_dir = _make_run_dir("mobsf-apk")
        lane = _run_mobsf_lane(apk, run_dir)
        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(apk),
                "type": "apk",
                "hashes": {"sha256": _sha256(apk)},
                "package": None,
                "app_name": Path(apk_path).stem,
            },
            "scan": {
                "status": "success" if lane["ok"] else "partial_success",
                "ok": lane["ok"],
                "tools_used": ["mobsf"],
                "notes": [
                    f"MobSF backend mode: {lane['backend']['mode']}",
                    f"MobSF local config path: {MOBSF_LOCAL_CONFIG_PATH}",
                    f"MobSF example config path: {MOBSF_EXAMPLE_CONFIG_PATH}",
                ],
                "errors": [f"mobsf: {error}" for error in lane.get("errors", [])],
            },
            "findings": lane["findings"],
            "artifacts": {
                "run_dir": str(run_dir),
                **lane["artifacts"],
            },
            "raw_results": {
                "mobsf": lane["raw_results"],
            },
            "summary": lane["summary"],
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
        report["artifacts"].update(persisted_artifacts)
        _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_report = Path(report["artifacts"]["persisted_report_path"])
        persisted_report.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        _write_persisted_readme(Path(report["artifacts"]["persisted_dir"]), report)
        return report
    except Exception as exc:
        return {
            "run_id": None,
            "artifact": {"path": apk_path, "type": "apk", "project_name": project_name},
            "scan": {
                "status": "error",
                "ok": False,
                "tools_used": ["mobsf"],
                "notes": [],
                "errors": [str(exc)],
            },
            "findings": {
                "domains": [],
                "urls": [],
                "repo_urls": [],
                "endpoints": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "artifacts": {},
            "raw_results": {},
            "summary": {
                "domains_count": 0,
                "urls_count": 0,
                "repo_urls_count": 0,
                "api_endpoints_count": 0,
                "candidate_secrets_count": 0,
                "decoded_hits_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
                "mobsf_findings_count": 0,
            },
        }


@mcp.tool()
def apk_smoke_test(apk_path: str, project_name: str) -> dict[str, Any]:
    """Run APK smoke tests with apkleaks, JADX and apktool."""
    try:
        project_name = _require_project_name(project_name)
        apk = _resolve_file(apk_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(apk, "apk_smoke_test", scanner_config)
        run_dir = _make_run_dir("apk")
        baseline = _run_apk_baseline(apk, run_dir)
        ok = all(item["ok"] for item in baseline["results"].values())
        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(apk),
                "type": "apk",
                "hashes": {"sha256": _sha256(apk)},
                "package": None,
                "app_name": Path(apk_path).stem,
            },
            "scan": {
                "status": "success" if ok else "partial_success",
                "ok": ok,
                "tools_used": ["apkleaks", "jadx", "apktool"],
                "notes": list(baseline.get("warnings") or []),
                "warnings": list(baseline.get("warnings") or []),
                "errors": [
                    _format_tool_failure(tool_name, result)
                    for tool_name, result in baseline["results"].items()
                    if not result["ok"]
                ],
            },
            "results": baseline["results"],
            "artifacts": {
                "run_dir": str(run_dir),
                "apkleaks_report": str(baseline["apkleaks_report"]),
                "jadx_dir": str(baseline["jadx_dir"]),
                "apktool_dir": str(baseline["apktool_dir"]),
            },
            "raw_results": {
                "apkleaks_json": baseline["apkleaks_json"],
                "grep_results": baseline["grep_results"],
                "diagnostics": baseline.get("diagnostics", {}),
            },
            "diagnostics": baseline.get("diagnostics", {}),
            "summary": {
                "candidate_secrets_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
            },
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
        report["artifacts"].update(persisted_artifacts)
        _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        Path(report["artifacts"]["persisted_report_path"]).write_text(
            json.dumps(report, indent=2, ensure_ascii=True),
            encoding="utf-8",
        )
        _write_persisted_readme(Path(report["artifacts"]["persisted_dir"]), report)
        return report
    except Exception as exc:
        return {"ok": False, "error": str(exc), "input": apk_path, "project_name": project_name}


@mcp.tool()
def apk_static_analysis(apk_path: str, project_name: str, enable_external_tools: bool = False) -> dict[str, Any]:
    """Run deeper APK static analysis with MobSF, apkleaks, JADX, apktool, trufflehog, gitleaks, regex and decode passes."""
    try:
        project_name = _require_project_name(project_name)
        apk = _resolve_file(apk_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(apk, "apk_static_analysis", scanner_config)
        run_dir = _make_run_dir("apk-deep")
        baseline = _run_apk_baseline(apk, run_dir)
        identity = _extract_app_identity(baseline["jadx_dir"], baseline["apkleaks_json"])
        external_tools_enabled = bool(enable_external_tools)
        mobsf_result = (
            _run_mobsf_lane(
                apk,
                run_dir,
                manifest_path=baseline["apktool_dir"] / "AndroidManifest.xml",
            )
            if external_tools_enabled
            else _skipped_mobsf_lane()
        )
        scan_roots = _select_apk_scan_roots(
            baseline["jadx_dir"],
            baseline["apktool_dir"],
            identity["package"],
        )
        cert_keystore_inventory = _collect_cert_keystore_inventory(scan_roots)
        sensitive_file_findings = _collect_sensitive_file_secret_findings(scan_roots)
        trufflehog_output = run_dir / "trufflehog.jsonl"
        gitleaks_output = run_dir / "gitleaks.json"
        include_paths_file = _write_include_paths_file(run_dir)
        trufflehog_result = _run_trufflehog_scan(scan_roots, trufflehog_output, include_paths_file)
        trufflehog_entries = _safe_jsonl_load(trufflehog_output)
        gitleaks_result = _run_gitleaks_scan(
            [baseline["jadx_dir"], baseline["apktool_dir"]],
            gitleaks_output,
            GITLEAKS_CONFIG,
        )
        gitleaks_entries = _safe_json_load(gitleaks_output)
        regex_findings = _extract_regex_findings(scan_roots)
        trufflehog_findings = _extract_trufflehog_findings(trufflehog_entries)
        gitleaks_findings = _extract_gitleaks_findings(
            gitleaks_entries if isinstance(gitleaks_entries, list) else []
        )
        domains = _merge_value_findings(regex_findings["domains"], mobsf_result["findings"]["domains"])
        urls = _merge_value_findings(regex_findings["urls"], mobsf_result["findings"]["urls"])
        repo_urls = _merge_value_findings(regex_findings["repo_urls"], mobsf_result["findings"]["repo_urls"])
        api_endpoints = _merge_value_findings(
            regex_findings["api_endpoints"],
            mobsf_result["findings"]["api_endpoints"],
        )
        candidate_secrets = _merge_candidate_secret_findings(
            mobsf_result["findings"]["candidate_secrets"],
            trufflehog_findings,
            gitleaks_findings,
            regex_findings["candidate_secrets"],
            sensitive_file_findings,
        )
        scan_errors: list[str] = []
        for tool_name, result in baseline["results"].items():
            if result["ok"]:
                continue
            scan_errors.append(_format_tool_failure(tool_name, result))
        if not trufflehog_result["ok"]:
            scan_errors.append(_format_tool_failure("trufflehog", trufflehog_result))
        if not gitleaks_result["ok"]:
            scan_errors.append(_format_tool_failure("gitleaks", gitleaks_result))
        if external_tools_enabled and not mobsf_result["ok"]:
            for error in mobsf_result.get("errors", []) or ["tool failed"]:
                scan_errors.append(f"mobsf: {str(error).strip()[:400]}")

        vuln_findings: list[dict[str, Any]] = []
        vuln_summary = {
            "vulnerabilities_count": 0,
            "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
        }
        try:
            vulnerability_report = evaluate_android_vulnerabilities(
                baseline=baseline,
                scan_roots=scan_roots,
                identity=identity,
            )
            vuln_findings = _merge_vulnerability_findings(
                vulnerability_report["findings"],
                mobsf_result["findings"]["vulnerabilities"],
            )
            vuln_findings = _annotate_vulnerability_evidence_snippets(vuln_findings)
            candidate_secrets = _merge_candidate_secret_findings(
                candidate_secrets,
                _extract_vulnerability_derived_secrets(vuln_findings),
            )
            vuln_summary = {
                "vulnerabilities_count": len(vuln_findings),
                "vulnerabilities_by_severity": {
                    "high": sum(1 for item in vuln_findings if item.get("severity") == "high"),
                    "medium": sum(1 for item in vuln_findings if item.get("severity") == "medium"),
                    "low": sum(1 for item in vuln_findings if item.get("severity") == "low"),
                },
            }
        except Exception as exc:
            scan_errors.append(f"android_vuln_rules_v1: {exc}")

        scan_ok = (
            all(item["ok"] for item in baseline["results"].values())
            and trufflehog_result["ok"]
            and gitleaks_result["ok"]
            and mobsf_result["ok"]
            and not any(error.startswith("android_vuln_rules_v1:") for error in scan_errors)
        )

        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(apk),
                "type": "apk",
                "external_tools_enabled": external_tools_enabled,
                "hashes": {
                    "sha256": _sha256(apk),
                },
                "package": identity["package"],
                "app_name": identity["app_name"],
            },
            "scan": {
                "status": "success" if scan_ok else "partial_success",
                "ok": scan_ok,
                "tools_used": [
                    "apktool",
                    "jadx",
                    "apkleaks",
                    "trufflehog",
                    "gitleaks",
                    "regex_static",
                    "decode_pass",
                    "android_vuln_rules_v1",
                ]
                + (["mobsf"] if external_tools_enabled else []),
                "notes": [
                    *list(baseline.get("warnings") or []),
                    f"MobSF backend mode: {mobsf_result['backend']['mode']}",
                    "trufflehog executed with --no-verification, --no-update and --filter-unverified",
                    "gitleaks executed with the default rules plus scanner-tooling custom rules from rules/gitleaks.toml",
                    "decode pass attempts base64 and hex decoding on embedded string candidates",
                    "Android vulnerability findings are produced from the external catalog rules/android_oversecured_v1.yaml",
                ]
                + (
                    [f"MobSF local config path: {MOBSF_LOCAL_CONFIG_PATH}"]
                    if external_tools_enabled
                    else ["Las herramientas externas del job quedaron desactivadas; se omitio MobSF para evitar fallos de disponibilidad."]
                ),
                "warnings": list(baseline.get("warnings") or []),
                "errors": scan_errors,
            },
            "findings": {
                "domains": domains,
                "urls": urls,
                "repo_urls": repo_urls,
                "api_endpoints": api_endpoints,
                "candidate_secrets": candidate_secrets,
                "decoded_hits": regex_findings["decoded_hits"],
                "vulnerabilities": vuln_findings,
            },
            "cert_keystore_inventory": cert_keystore_inventory,
            "artifacts": {
                "run_dir": str(run_dir),
                "apkleaks_report": str(baseline["apkleaks_report"]),
                "trufflehog_report": str(trufflehog_output),
                "trufflehog_include_paths": str(include_paths_file),
                "gitleaks_report": str(gitleaks_output),
                "gitleaks_config": str(GITLEAKS_CONFIG),
                **mobsf_result["artifacts"],
                "jadx_dir": str(baseline["jadx_dir"]),
                "apktool_dir": str(baseline["apktool_dir"]),
                "scan_roots": [str(root) for root in scan_roots],
                "rules_catalog": str((SCANNER_ROOT / "rules" / "android_oversecured_v1.yaml")),
            },
            "raw_results": {
                "baseline": baseline["results"],
                "grep_results": baseline["grep_results"],
                "mobsf": mobsf_result["raw_results"],
                "trufflehog": trufflehog_result,
                "gitleaks": gitleaks_result,
                "vulnerability_rules": vuln_summary,
                "diagnostics": baseline.get("diagnostics", {}),
            },
            "diagnostics": baseline.get("diagnostics", {}),
        }

        report["summary"] = {
            "domains_count": len(report["findings"]["domains"]),
            "urls_count": len(report["findings"]["urls"]),
            "repo_urls_count": len(report["findings"]["repo_urls"]),
            "api_endpoints_count": len(report["findings"]["api_endpoints"]),
            "candidate_secrets_count": len(report["findings"]["candidate_secrets"]),
            "decoded_hits_count": len(report["findings"]["decoded_hits"]),
            "vulnerabilities_count": vuln_summary["vulnerabilities_count"],
            "vulnerabilities_by_severity": vuln_summary["vulnerabilities_by_severity"],
            "mobsf_findings_count": mobsf_result["summary"]["mobsf_findings_count"],
            "cert_keystores_count": len(cert_keystore_inventory),
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts: dict[str, str] = {}
        try:
            persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
            report["artifacts"].update(persisted_artifacts)
            _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        except Exception as exc:
            scan_errors.append(f"persist_artifacts: {exc}")
            report["scan"]["ok"] = False
            report["scan"]["status"] = "partial_success"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        if persisted_artifacts:
            persisted_dir = Path(persisted_artifacts["persisted_dir"])
            persisted_report_path = Path(persisted_artifacts["persisted_report_path"])
            persisted_report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
            _write_persisted_readme(persisted_dir, report)
        return report
    except Exception as exc:
        return {
            "run_id": None,
            "artifact": {
                "path": apk_path,
                "type": "apk",
                "project_name": project_name,
            },
            "scan": {
                "status": "error",
                "ok": False,
                "tools_used": [
                    "apktool",
                    "jadx",
                    "apkleaks",
                    "mobsf",
                    "trufflehog",
                    "gitleaks",
                    "regex_static",
                    "decode_pass",
                ],
                "notes": [],
                "errors": [str(exc)],
            },
            "findings": {
                "domains": [],
                "urls": [],
                "repo_urls": [],
                "endpoints": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "artifacts": {},
            "raw_results": {},
            "summary": {
                "domains_count": 0,
                "urls_count": 0,
                "repo_urls_count": 0,
                "api_endpoints_count": 0,
                "candidate_secrets_count": 0,
                "decoded_hits_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
                "mobsf_findings_count": 0,
            },
        }


@mcp.tool()
def elf_static_analysis(sample_path: str, project_name: str) -> dict[str, Any]:
    """Run static analysis for Linux/embedded ELF binaries using file, readelf, objdump, rabin2 and strings."""
    try:
        project_name = _require_project_name(project_name)
        sample = _resolve_file(sample_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(sample, "elf_static_analysis", scanner_config)
        run_dir = _make_run_dir("elf")
        elf_result = _analyze_embedded_elf(sample, run_dir)
        file_output = Path(elf_result["artifacts"]["file"]).read_text(encoding="utf-8", errors="ignore")
        if "ELF" not in file_output:
            raise ValueError(f"Input is not an ELF binary: {sample}")
        info = elf_result["metadata"]
        notes = _build_elf_static_notes(
            info,
            legibility=elf_result["legibility"],
            findings=elf_result["findings"],
        )
        scan_ok = elf_result["ok"]
        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(sample),
                "type": "elf",
                "hashes": {"sha256": _sha256(sample)},
                "app_name": sample.stem,
                "package": None,
                "architecture": info.get("arch"),
                "bits": int(info["bits"]) if info.get("bits", "").isdigit() else None,
                "os": info.get("os"),
                "interpreter": info.get("intrp"),
                "stripped": info.get("stripped", "").lower() == "true",
                "linkage": "dynamic" if info.get("static", "").lower() == "false" else "static",
            },
            "scan": {
                "status": "success" if scan_ok else "partial_success",
                "ok": scan_ok,
                "tools_used": [
                    "file",
                    "readelf",
                    "objdump",
                    "rabin2",
                    "strings",
                    "regex_static",
                    "decode_pass",
                ],
                "notes": notes,
                "errors": elf_result["errors"],
            },
            "findings": {
                "domains": elf_result["findings"]["domains"],
                "ips": elf_result["findings"]["ips"],
                "urls": elf_result["findings"]["urls"],
                "repo_urls": elf_result["findings"]["repo_urls"],
                "api_endpoints": elf_result["findings"]["api_endpoints"],
                "candidate_secrets": elf_result["findings"]["candidate_secrets"],
                "decoded_hits": elf_result["findings"]["decoded_hits"],
                "vulnerabilities": [],
            },
            "artifacts": {
                "run_dir": str(run_dir),
                **elf_result["artifacts"],
            },
            "raw_results": {
                "baseline": elf_result["raw_results"],
                "metadata": info,
                "legibility": elf_result["legibility"],
                "playbook_path": str(STATIC_BINARY_ANALYSIS_PLAYBOOK),
            },
            "summary": {
                "domains_count": elf_result["summary"]["domains_count"],
                "ips_count": elf_result["summary"]["ips_count"],
                "urls_count": elf_result["summary"]["urls_count"],
                "repo_urls_count": elf_result["summary"]["repo_urls_count"],
                "api_endpoints_count": elf_result["summary"]["api_endpoints_count"],
                "candidate_secrets_count": elf_result["summary"]["candidate_secrets_count"],
                "decoded_hits_count": elf_result["summary"]["decoded_hits_count"],
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
            },
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts: dict[str, str] = {}
        try:
            persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
            report["artifacts"].update(persisted_artifacts)
            _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        except Exception as exc:
            report["scan"]["errors"].append(f"persist_artifacts: {exc}")
            report["scan"]["ok"] = False
            report["scan"]["status"] = "partial_success"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        if persisted_artifacts:
            persisted_dir = Path(persisted_artifacts["persisted_dir"])
            persisted_report_path = Path(persisted_artifacts["persisted_report_path"])
            persisted_report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
            _write_persisted_readme(persisted_dir, report)
        return report
    except Exception as exc:
        return {
            "run_id": None,
            "artifact": {
                "path": sample_path,
                "type": "elf",
                "project_name": project_name,
            },
            "scan": {
                "status": "error",
                "ok": False,
                "tools_used": [
                    "file",
                    "readelf",
                    "objdump",
                    "rabin2",
                    "strings",
                    "regex_static",
                    "decode_pass",
                ],
                "notes": [],
                "errors": [str(exc)],
            },
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [],
                "repo_urls": [],
                "endpoints": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "artifacts": {},
            "raw_results": {},
            "summary": {
                "domains_count": 0,
                "ips_count": 0,
                "urls_count": 0,
                "repo_urls_count": 0,
                "api_endpoints_count": 0,
                "candidate_secrets_count": 0,
                "decoded_hits_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
            },
        }


def _xml_local_name(tag: str) -> str:
    return str(tag or "").rsplit("}", 1)[-1]


def _xml_namespace(tag: str) -> str:
    value = str(tag or "")
    if value.startswith("{") and "}" in value:
        return value[1:].split("}", 1)[0]
    return ""


def _xml_text(element: ET.Element | None) -> str:
    return " ".join(part.strip() for part in element.itertext() if part.strip()) if element is not None else ""


def _parse_windows_package_manifest(payload: bytes, member_name: str) -> dict[str, Any]:
    root = ET.fromstring(payload)
    root_kind = _xml_local_name(root.tag).lower()
    manifest_kind = "bundle" if root_kind == "bundle" or "bundlemanifest" in member_name.lower() else "package"
    identity_element = next((item for item in root.iter() if _xml_local_name(item.tag) == "Identity"), None)
    identity = dict(identity_element.attrib) if identity_element is not None else {}

    properties: dict[str, str] = {}
    properties_element = next((item for item in root.iter() if _xml_local_name(item.tag) == "Properties"), None)
    if properties_element is not None:
        for child in properties_element:
            value = _xml_text(child)
            if value:
                properties[_xml_local_name(child.tag)] = value

    capabilities: list[dict[str, str]] = []
    for item in root.iter():
        local_name = _xml_local_name(item.tag)
        if not local_name.endswith("Capability"):
            continue
        name = str(item.attrib.get("Name") or item.attrib.get("name") or "").strip()
        if not name:
            continue
        namespace = _xml_namespace(item.tag)
        capabilities.append(
            {
                "kind": local_name,
                "name": name,
                "namespace": namespace,
                "restricted": "restrictedcapabilities" in namespace.lower() or name == "runFullTrust",
            }
        )

    dependencies: list[dict[str, str]] = []
    for item in root.iter():
        if _xml_local_name(item.tag) not in {"PackageDependency", "MainPackageDependency", "TargetDeviceFamily"}:
            continue
        dependencies.append({"kind": _xml_local_name(item.tag), **{str(key): str(value) for key, value in item.attrib.items()}})

    applications: list[dict[str, Any]] = []
    for item in root.iter():
        if _xml_local_name(item.tag) != "Application":
            continue
        extensions: list[dict[str, Any]] = []
        execution_aliases: list[str] = []
        for child in item.iter():
            local_name = _xml_local_name(child.tag)
            if local_name == "Extension":
                extensions.append({str(key): str(value) for key, value in child.attrib.items()})
            elif local_name == "ExecutionAlias":
                alias = str(child.attrib.get("Alias") or "").strip()
                if alias:
                    execution_aliases.append(alias)
        applications.append(
            {
                **{str(key): str(value) for key, value in item.attrib.items()},
                "extensions": extensions,
                "execution_aliases": sorted(set(execution_aliases)),
            }
        )

    bundle_packages: list[dict[str, str]] = []
    if manifest_kind == "bundle":
        for item in root.iter():
            if _xml_local_name(item.tag) == "Package":
                bundle_packages.append({str(key): str(value) for key, value in item.attrib.items()})

    full_trust_indicators: set[str] = set()
    for capability in capabilities:
        if capability["name"] == "runFullTrust":
            full_trust_indicators.add("capability:runFullTrust")
    for application in applications:
        entry_point = str(application.get("EntryPoint") or "")
        if "fulltrust" in entry_point.lower():
            full_trust_indicators.add(f"entry_point:{entry_point}")
        for extension in application.get("extensions", []):
            category = str(extension.get("Category") or "")
            if "fulltrust" in category.lower():
                full_trust_indicators.add(f"extension:{category}")

    return {
        "member_name": member_name,
        "manifest_kind": manifest_kind,
        "identity": identity,
        "properties": properties,
        "capabilities": capabilities,
        "dependencies": dependencies,
        "applications": applications,
        "bundle_packages": bundle_packages,
        "full_trust_requested": bool(full_trust_indicators),
        "full_trust_indicators": sorted(full_trust_indicators),
    }


def _parse_appx_block_map(payload: bytes, member_name: str) -> dict[str, Any]:
    root = ET.fromstring(payload)
    files = [item for item in root.iter() if _xml_local_name(item.tag) == "File"]
    blocks = [item for item in root.iter() if _xml_local_name(item.tag) == "Block"]
    return {
        "member_name": member_name,
        "hash_method": str(root.attrib.get("HashMethod") or ""),
        "file_count": len(files),
        "block_count": len(blocks),
    }


def _zip_member_safe(member_name: str) -> bool:
    normalized = str(member_name or "").replace("\\", "/")
    path = Path(normalized)
    first_part = path.parts[0] if path.parts else ""
    return (
        bool(normalized)
        and "\x00" not in normalized
        and not path.is_absolute()
        and ".." not in path.parts
        and not first_part.endswith(":")
    )


def _zip_info_is_symlink(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & 0o170000) == 0o120000


def _write_zip_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, destination: Path) -> None:
    if not _zip_member_safe(info.filename) or _zip_info_is_symlink(info):
        raise ValueError(f"unsafe_zip_member:{info.filename}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with archive.open(info) as source, destination.open("wb") as target:
        shutil.copyfileobj(source, target, length=1024 * 1024)


def _tool_result_brief(result: dict[str, Any]) -> dict[str, Any]:
    detail = str(result.get("error") or result.get("stderr") or "").strip()
    return {
        "ok": bool(result.get("ok")),
        "skipped": bool(result.get("skipped")),
        "exit_code": result.get("exit_code"),
        "reason": str(result.get("reason") or ""),
        "error": detail[:400],
    }


def _analyze_appx_signature(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    output_dir: Path,
) -> dict[str, Any]:
    raw_signature = archive.read(info)
    cms_payload = raw_signature[4:] if raw_signature.startswith(b"PKCX") else raw_signature
    signature_path = output_dir / "AppxSignature.p7x"
    cms_path = output_dir / "AppxSignature.cms"
    signature_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.write_bytes(raw_signature)
    cms_path.write_bytes(cms_payload)
    command = [
        _tool_command("openssl"),
        "pkcs7",
        "-inform",
        "DER",
        "-in",
        str(cms_path),
        "-print_certs",
        "-noout",
    ]
    result = _run_optional_tool("openssl", command, timeout=60)
    certificate_lines = [
        line.strip()
        for line in str(result.get("stdout") or "").splitlines()
        if line.strip().lower().startswith(("subject=", "issuer="))
    ]
    return {
        "member_name": info.filename,
        "present": True,
        "format_magic": "PKCX" if raw_signature.startswith(b"PKCX") else "PKCS7_DER_OR_UNKNOWN",
        "sha256": hashlib.sha256(raw_signature).hexdigest(),
        "size": len(raw_signature),
        "certificate_parse_status": "parsed" if result.get("ok") else "unparsed",
        "certificates": certificate_lines,
        "cryptographic_verification": "not_performed",
        "limitation": "Se extrajo metadata PKCS#7, pero no se valido la cadena ni la integridad completa del BlockMap.",
        "tool_result": _tool_result_brief(result),
        "signature_path": str(signature_path),
        "cms_path": str(cms_path),
    }


def _windows_package_pe_inventory(
    archive: zipfile.ZipFile,
    infos: list[zipfile.ZipInfo],
    manifests: list[dict[str, Any]],
    output_dir: Path,
) -> list[dict[str, Any]]:
    preferred_executables = {
        str(application.get("Executable") or "").replace("\\", "/").lower()
        for manifest in manifests
        for application in manifest.get("applications", [])
        if str(application.get("Executable") or "").strip()
    }
    pe_infos = [
        info
        for info in infos
        if not info.is_dir()
        and _zip_member_safe(info.filename)
        and not _zip_info_is_symlink(info)
        and Path(info.filename.replace("\\", "/")).suffix.lower() in {".exe", ".dll"}
    ]
    pe_infos.sort(
        key=lambda item: (
            0 if item.filename.replace("\\", "/").lower() in preferred_executables else 1,
            0 if Path(item.filename.replace("\\", "/")).suffix.lower() == ".exe" else 1,
            item.file_size,
            item.filename.lower(),
        )
    )
    inventory: list[dict[str, Any]] = []
    rules_dir = _capa_rules_dir()
    for index, info in enumerate(pe_infos):
        record: dict[str, Any] = {
            "member_name": info.filename,
            "size": info.file_size,
            "is_declared_application": info.filename.replace("\\", "/").lower() in preferred_executables,
            "metadata_analyzed": False,
            "deep_analyzed": False,
        }
        if info.file_size > MAX_WINDOWS_PACKAGE_PE_BYTES:
            record["skip_reason"] = "pe_member_too_large"
            inventory.append(record)
            continue
        if index >= MAX_WINDOWS_PACKAGE_PE_ANALYSES:
            record["skip_reason"] = "pe_analysis_limit_reached"
            inventory.append(record)
            continue
        member_name = Path(info.filename.replace("\\", "/")).name
        member_dir = output_dir / f"{index + 1:02d}-{_sanitize_artifact_name(member_name, fallback='binary')}"
        input_path = member_dir / member_name
        _write_zip_member(archive, info, input_path)
        record["sha256"] = _sha256(input_path)
        record["analysis_input_path"] = str(input_path)
        file_result = _run_optional_tool("file", [_tool_command("file"), "-b", str(input_path)], timeout=60)
        rabin2_result = _run_optional_tool("rabin2", [_tool_command("rabin2"), "-Ij", str(input_path)], timeout=180)
        record["file_description"] = str(file_result.get("stdout") or "").strip()[:500]
        record["file_result"] = _tool_result_brief(file_result)
        record["rabin2_result"] = _tool_result_brief(rabin2_result)
        if rabin2_result.get("ok") and str(rabin2_result.get("stdout") or "").strip():
            rabin2_path = member_dir / "rabin2-info.json"
            rabin2_path.write_text(str(rabin2_result["stdout"]), encoding="utf-8")
            record["rabin2_path"] = str(rabin2_path)
        record["metadata_analyzed"] = True

        if index < MAX_WINDOWS_PACKAGE_DEEP_PE_ANALYSES:
            capa_command = [_tool_command("capa"), "-j", str(input_path)]
            if rules_dir:
                capa_command = [_tool_command("capa"), "-r", rules_dir, "-j", str(input_path)]
            capa_result = _run_optional_tool("capa", capa_command, timeout=600)
            record["capa_result"] = _tool_result_brief(capa_result)
            if capa_result.get("ok") and str(capa_result.get("stdout") or "").strip():
                capa_path = member_dir / "capa.json"
                capa_path.write_text(str(capa_result["stdout"]), encoding="utf-8")
                record["capa_path"] = str(capa_path)

            if info.file_size > FLOSS_DIRECT_MAX_FILE_BYTES:
                floss_result = _skipped_tool_result(
                    [_tool_command("floss"), "-j", str(input_path)],
                    "file_too_large_for_floss_direct",
                )
            else:
                floss_result = _run_optional_tool(
                    "floss",
                    [_tool_command("floss"), "-j", str(input_path)],
                    timeout=600,
                )
            record["floss_result"] = _tool_result_brief(floss_result)
            if floss_result.get("ok") and not floss_result.get("skipped") and str(floss_result.get("stdout") or "").strip():
                floss_path = member_dir / "floss.json"
                floss_path.write_text(str(floss_result["stdout"]), encoding="utf-8")
                record["floss_path"] = str(floss_path)
            record["deep_analyzed"] = True
        inventory.append(record)
    return inventory


def _analyze_windows_package(sample: Path, run_dir: Path) -> dict[str, Any]:
    output_dir = _script_tool_outputs_root(run_dir) / "windows-package"
    output_dir.mkdir(parents=True, exist_ok=True)
    analysis: dict[str, Any] = {
        "format": sample.suffix.lower().lstrip("."),
        "status": "success",
        "manifests": [],
        "block_maps": [],
        "signatures": [],
        "embedded_packages": [],
        "pe_inventory": [],
        "warnings": [],
    }
    if not zipfile.is_zipfile(sample):
        analysis["status"] = "error"
        analysis["warnings"].append("El archivo no es un contenedor ZIP MSIX/AppX valido.")
        return analysis
    try:
        with zipfile.ZipFile(sample) as archive:
            infos = archive.infolist()
            for info in infos:
                if not _zip_member_safe(info.filename) or _zip_info_is_symlink(info):
                    analysis["warnings"].append(f"unsafe_package_member_skipped:{info.filename}")
                    continue
                normalized = info.filename.replace("\\", "/").strip("/").lower()
                if normalized in {"appxmanifest.xml", "appxmetadata/appxbundlemanifest.xml"}:
                    if info.file_size > MAX_WINDOWS_PACKAGE_METADATA_BYTES:
                        analysis["warnings"].append(f"manifest_too_large:{info.filename}:{info.file_size}")
                        continue
                    try:
                        manifest = _parse_windows_package_manifest(archive.read(info), info.filename)
                        analysis["manifests"].append(manifest)
                        manifest_copy = output_dir / "manifests" / Path(info.filename).name
                        manifest_copy.parent.mkdir(parents=True, exist_ok=True)
                        manifest_copy.write_bytes(archive.read(info))
                        manifest["extracted_path"] = str(manifest_copy)
                    except (ET.ParseError, OSError, RuntimeError, ValueError) as exc:
                        analysis["warnings"].append(f"manifest_parse_failed:{info.filename}:{exc}")
                elif normalized.endswith("appxblockmap.xml"):
                    if info.file_size > MAX_WINDOWS_PACKAGE_METADATA_BYTES:
                        analysis["warnings"].append(f"blockmap_too_large:{info.filename}:{info.file_size}")
                        continue
                    try:
                        analysis["block_maps"].append(_parse_appx_block_map(archive.read(info), info.filename))
                    except (ET.ParseError, OSError, RuntimeError, ValueError) as exc:
                        analysis["warnings"].append(f"blockmap_parse_failed:{info.filename}:{exc}")
                elif normalized.endswith("appxsignature.p7x"):
                    if info.file_size > MAX_WINDOWS_PACKAGE_SIGNATURE_BYTES:
                        analysis["warnings"].append(f"signature_too_large:{info.filename}:{info.file_size}")
                    else:
                        analysis["signatures"].append(_analyze_appx_signature(archive, info, output_dir / "signature"))
                elif Path(normalized).suffix in {".msix", ".appx", ".msixbundle", ".appxbundle"}:
                    analysis["embedded_packages"].append(
                        {"member_name": info.filename, "size": info.file_size, "compressed_size": info.compress_size}
                    )
            analysis["pe_inventory"] = _windows_package_pe_inventory(
                archive,
                infos,
                analysis["manifests"],
                output_dir / "pe",
            )
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
        analysis["status"] = "error"
        analysis["warnings"].append(f"windows_package_analysis_failed:{exc}")

    if not analysis["manifests"]:
        analysis["status"] = "partial_success" if analysis["status"] == "success" else analysis["status"]
        analysis["warnings"].append("No se encontro un manifiesto AppX reconocible.")
    elif analysis["warnings"] and analysis["status"] == "success":
        analysis["status"] = "partial_success"
    analysis["summary"] = {
        "manifest_count": len(analysis["manifests"]),
        "capabilities_count": sum(len(item.get("capabilities", [])) for item in analysis["manifests"]),
        "applications_count": sum(len(item.get("applications", [])) for item in analysis["manifests"]),
        "embedded_packages_count": len(analysis["embedded_packages"]),
        "pe_count": len(analysis["pe_inventory"]),
        "pe_metadata_analyzed_count": sum(1 for item in analysis["pe_inventory"] if item.get("metadata_analyzed")),
        "pe_deep_analyzed_count": sum(1 for item in analysis["pe_inventory"] if item.get("deep_analyzed")),
        "signature_present": bool(analysis["signatures"]),
        "full_trust_requested": any(item.get("full_trust_requested") for item in analysis["manifests"]),
    }
    analysis_path = output_dir / "analysis.json"
    analysis_path.write_text(json.dumps(analysis, indent=2, ensure_ascii=True), encoding="utf-8")
    analysis["analysis_path"] = str(analysis_path)
    return analysis


@mcp.tool()
def binary_smoke_test(sample_path: str, project_name: str) -> dict[str, Any]:
    """Run binary smoke tests with capa and FLOSS when the input is an executable binary."""
    try:
        project_name = _require_project_name(project_name)
        sample = _resolve_file(sample_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(sample, "binary_smoke_test", scanner_config)
        artifact_type = _infer_binary_artifact_type(sample)
        run_dir = _make_run_dir("binary")
        input_dir = _readable_root(run_dir) / "input"
        input_dir.mkdir(parents=True, exist_ok=True)
        input_copy = input_dir / _sanitize_artifact_name(sample.name, fallback=f"sample{sample.suffix or '.bin'}")
        shutil.copy2(sample, input_copy)
        capa_report = run_dir / "capa.json"
        floss_report = run_dir / "floss.json"
        notes: list[str] = []
        windows_package_analysis: dict[str, Any] | None = None
        if artifact_type in WINDOWS_PACKAGE_TYPES:
            windows_package_analysis = _analyze_windows_package(sample, run_dir)
            package_summary = windows_package_analysis.get("summary", {}) or {}
            notes.append(
                "Paquete Windows inspeccionado: "
                f"{int(package_summary.get('manifest_count') or 0)} manifiestos, "
                f"{int(package_summary.get('pe_count') or 0)} binarios PE y "
                f"{int(package_summary.get('capabilities_count') or 0)} capabilities."
            )
            notes.extend(str(item) for item in windows_package_analysis.get("warnings", [])[:20])

        capa_command = [_tool_command("capa"), "-j", str(sample)]
        rules_dir = _capa_rules_dir()
        if rules_dir:
            capa_command = [_tool_command("capa"), "-r", rules_dir, "-j", str(sample)]
        floss_command = [_tool_command("floss"), "-j", str(sample)]

        if artifact_type in BINARY_DIRECT_TOOL_CONTAINER_TYPES:
            reason = f"{artifact_type}_container_materialized_in_readable_tree"
            notes.append(
                f"Se omite capa/FLOSS directo sobre {artifact_type}; el contenido extraido se materializa y se revisa por strings/observables."
            )
            capa_result = _skipped_tool_result(capa_command, reason)
            floss_result = _skipped_tool_result(floss_command, reason)
        else:
            if not rules_dir:
                notes.append("No se encontro SCANNER_CAPA_RULES_DIR; capa puede fallar si la instalacion no incluye reglas embebidas.")
            capa_result = _run_optional_tool("capa", capa_command, timeout=900)
            if capa_result["ok"] and not capa_result.get("skipped"):
                capa_report.write_text(capa_result["stdout"])

            try:
                sample_size = sample.stat().st_size
            except OSError:
                sample_size = 0
            if sample_size > FLOSS_DIRECT_MAX_FILE_BYTES:
                notes.append(
                    f"Se omite FLOSS directo porque el archivo supera {FLOSS_DIRECT_MAX_FILE_BYTES} bytes; los strings se extraen por la capa secret_scan."
                )
                floss_result = _skipped_tool_result(floss_command, "file_too_large_for_floss_direct")
            else:
                floss_result = _run_optional_tool("floss", floss_command, timeout=900)
                if floss_result["ok"] and not floss_result.get("skipped"):
                    floss_report.write_text(floss_result["stdout"])

        package_ok = not windows_package_analysis or windows_package_analysis.get("status") != "error"
        package_partial = bool(windows_package_analysis and windows_package_analysis.get("status") == "partial_success")
        ok = capa_result["ok"] and floss_result["ok"] and package_ok
        manifests = list((windows_package_analysis or {}).get("manifests") or [])
        primary_manifest = manifests[0] if manifests else {}
        package_identity = dict(primary_manifest.get("identity") or {})
        package_properties = dict(primary_manifest.get("properties") or {})
        app_name = str(package_properties.get("DisplayName") or package_identity.get("Name") or sample.stem)
        if app_name.lower().startswith("ms-resource:"):
            app_name = str(package_identity.get("Name") or sample.stem)
        tool_names = ["capa", "floss"]
        if windows_package_analysis:
            tool_names = ["unzip", "file", "rabin2", "capa", "floss", "openssl"]
        scan_errors = [
            f"{tool_name}: {(result.get('error') or result.get('stderr') or result.get('stdout') or 'tool failed').strip()[:400]}"
            for tool_name, result in {"capa": capa_result, "floss": floss_result}.items()
            if not result["ok"]
        ]
        if windows_package_analysis and windows_package_analysis.get("status") == "error":
            scan_errors.extend(str(item) for item in windows_package_analysis.get("warnings", [])[:10])
        scan_status = "success" if ok and not package_partial else "partial_success"
        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(sample),
                "type": artifact_type,
                "hashes": {"sha256": _sha256(sample)},
                "package": package_identity.get("Name") or None,
                "publisher": package_identity.get("Publisher") or None,
                "version": package_identity.get("Version") or None,
                "architecture": package_identity.get("ProcessorArchitecture") or None,
                "app_name": app_name,
            },
            "scan": {
                "status": scan_status,
                "ok": ok,
                "tools_used": tool_names,
                "notes": notes,
                "errors": scan_errors,
            },
            "results": {
                "capa": capa_result,
                "floss": floss_result,
                "windows_package": windows_package_analysis or {},
            },
            "windows_package_analysis": windows_package_analysis or {},
            "artifacts": {
                "run_dir": str(run_dir),
                "input_copy_path": str(input_copy),
                "capa": str(capa_report),
                "floss": str(floss_report),
                "windows_package_analysis_path": str((windows_package_analysis or {}).get("analysis_path") or ""),
            },
            "raw_results": {},
            "summary": {
                "candidate_secrets_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
                "windows_package": dict((windows_package_analysis or {}).get("summary") or {}),
            },
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
        report["artifacts"].update(persisted_artifacts)
        _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        Path(report["artifacts"]["persisted_report_path"]).write_text(
            json.dumps(report, indent=2, ensure_ascii=True),
            encoding="utf-8",
        )
        _write_persisted_readme(Path(report["artifacts"]["persisted_dir"]), report)
        return report
    except Exception as exc:
        return {"ok": False, "error": str(exc), "input": sample_path, "project_name": project_name}


@mcp.tool()
def firmware_static_analysis(blob_path: str, project_name: str) -> dict[str, Any]:
    """Run family-aware static analysis for firmware packages and blobs with conditional deep methodology."""
    try:
        project_name = _require_project_name(project_name)
        blob = _resolve_file(blob_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(blob, "firmware_static_analysis", scanner_config)
        run_dir = _make_run_dir("firmware-deep")
        prepared = _prepare_firmware_inputs(blob, run_dir)
        initial_roots = [prepared["source_root"]] if isinstance(prepared["source_root"], Path) and prepared["source_root"].exists() else [blob]
        methodology_steps: list[dict[str, Any]] = []
        initial_family = _classify_firmware_family(
            blob=blob,
            prepared=prepared,
            scan_roots=initial_roots,
            unblob_runs=[],
        )
        _record_methodology_step(
            methodology_steps,
            phase="classification",
            title="Clasificacion inicial por familia",
            status="success",
            reason=(
                f"Se detecto inicialmente la familia {initial_family['family_detected']} "
                f"con confianza {initial_family['family_confidence']} a partir del contenedor y markers tempranos."
            ),
            artifacts=[str(prepared["source_root"])],
            details={"scores": initial_family["scores"], "evidence": initial_family["family_evidence"]},
        )

        if initial_family["family_detected"] in {"android_ota_ab", "packaged_agent"}:
            baseline = {"prepared": prepared, "extract_roots": [], "unblob_runs": []}
        else:
            baseline = _run_firmware_baseline(blob, run_dir, prepared=prepared)

        post_scan_roots: list[Path] = []
        source_root = baseline["prepared"]["source_root"]
        if isinstance(source_root, Path) and source_root.exists():
            post_scan_roots.append(source_root)
        post_scan_roots.extend(root for root in baseline["extract_roots"] if root.exists())
        family = _classify_firmware_family(
            blob=blob,
            prepared=baseline["prepared"],
            scan_roots=post_scan_roots or initial_roots,
            unblob_runs=baseline["unblob_runs"],
        )
        if family["family_detected"] != initial_family["family_detected"]:
            family["pivoted"] = True
            family["pivot_reason"] = (
                f"Pivot desde {initial_family['family_detected']} hacia {family['family_detected']} "
                "por evidencia nueva encontrada durante la extraccion."
            )
            _record_methodology_step(
                methodology_steps,
                phase="classification",
                title="Pivot de familia",
                status="success",
                reason=family["pivot_reason"],
                artifacts=[str(path) for path in post_scan_roots[:8]],
                details={"scores": family["scores"], "evidence": family["family_evidence"]},
            )
        family["analysis_plan_executed"] = []

        scan_errors: list[str] = []
        for run in baseline["unblob_runs"]:
            if run["ok"]:
                continue
            detail = run.get("error") or run.get("stderr") or run.get("stdout") or "tool failed"
            scan_errors.append(f"unblob[{Path(run['input']).name}]: {str(detail).strip()[:400]}")

        if family["family_detected"] == "android_ota_ab":
            family_result = _analyze_android_ota_ab(
                blob=blob,
                baseline=baseline,
                run_dir=run_dir,
                scan_errors=scan_errors,
                methodology_steps=methodology_steps,
            )
            family_tools = [
                "payload-dumper-go",
                "simg2img",
                "fsck.erofs",
                "debugfs",
                "unpack_bootimg.py",
                "lz4",
                "cpio",
                "unzip",
                "aapt",
                "apkanalyzer",
                "syft",
                "grype",
                "avbtool",
                "openssl",
            ]
        elif family["family_detected"] == "router_ont_linux":
            family_result = _analyze_router_ont_linux(
                blob=blob,
                baseline=baseline,
                run_dir=run_dir,
                scan_errors=scan_errors,
                methodology_steps=methodology_steps,
            )
            family_tools = ["unblob", "binwalk", "openssl"]
        elif family["family_detected"] == "packaged_agent":
            family_result = _analyze_packaged_agent(
                baseline=baseline,
                run_dir=run_dir,
                scan_errors=scan_errors,
                methodology_steps=methodology_steps,
            )
            family_tools = []
        else:
            family_result = _analyze_generic_blob(
                blob=blob,
                baseline=baseline,
                run_dir=run_dir,
                scan_errors=scan_errors,
                methodology_steps=methodology_steps,
            )
            family_tools = ["unblob", "binwalk"]

        family["analysis_plan_executed"] = [
            {
                "phase": step["phase"],
                "title": step["title"],
                "status": step["status"],
            }
            for step in methodology_steps
        ]

        findings = {
            "domains": family_result["findings"]["domains"],
            "ips": family_result["findings"]["ips"],
            "urls": family_result["findings"]["urls"],
            "repo_urls": family_result["findings"]["repo_urls"],
            "api_endpoints": family_result["findings"]["api_endpoints"],
            "candidate_secrets": family_result["findings"]["candidate_secrets"],
            "decoded_hits": family_result["findings"]["decoded_hits"],
            "vulnerabilities": [],
        }
        embedded_elf_files = family_result["embedded_elf_files"]
        embedded_elf_results = family_result["embedded_elf_results"]
        tools_used = list(
            dict.fromkeys(
                [
                    "file",
                    "readelf",
                    "objdump",
                    "rabin2",
                    "strings",
                    "regex_static",
                    "decode_pass",
                    *([ "unblob" ] if baseline["unblob_runs"] else []),
                    *family_tools,
                ]
            )
        )
        scan_ok = not scan_errors and (
            any(run["ok"] for run in baseline["unblob_runs"]) if baseline["unblob_runs"] else True
        )
        note_parts = [
            (
                "Firmware reasoning flow: container classification -> family detection -> "
                "family-specific plan -> optional pivots -> aggregate -> persist."
            ),
            f"Container type resolved as {baseline['prepared']['container_type']}.",
            f"Family detected: {family['family_detected']} ({family['family_confidence']}).",
            f"Binary analysis playbook: {STATIC_BINARY_ANALYSIS_PLAYBOOK}",
        ]
        if family.get("pivot_reason"):
            note_parts.append(family["pivot_reason"])
        if embedded_elf_results:
            note_parts.append(
                "Use persisted embedded-elf artifacts to pivot into Ghidra/radare2 only when the family-specific static pass leaves gaps."
            )

        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(blob),
                "type": "firmware",
                "hashes": {"sha256": _sha256(blob)},
                "app_name": blob.stem,
                "package": None,
                "container_type": baseline["prepared"]["container_type"],
                "expanded": baseline["prepared"]["expanded"],
            },
            "scan": {
                "status": "success" if scan_ok else "partial_success",
                "ok": scan_ok,
                "tools_used": tools_used,
                "notes": note_parts,
                "errors": scan_errors,
            },
            "family": family,
            "analysis_plan_executed": family.get("analysis_plan_executed", []),
            "methodology_steps": methodology_steps,
            "partition_inventory": family_result["partition_inventory"],
            "filesystem_inventory": family_result["filesystem_inventory"],
            "boot_artifacts": family_result["boot_artifacts"],
            "apk_inventory": family_result["apk_inventory"],
            "apex_inventory": family_result["apex_inventory"],
            "cert_keystore_inventory": family_result["cert_keystore_inventory"],
            "sbom": family_result["sbom"],
            "active_validations": family_result["active_validations"],
            "findings": findings,
            "artifacts": {
                "run_dir": str(run_dir),
                "container_source_root": str(source_root),
                "input_files": [str(path) for path in baseline["prepared"]["input_files"]],
                "extract_roots": [str(path) for path in baseline["extract_roots"]],
                "scan_roots": [str(path) for path in family_result["scan_roots"]],
                "unblob_reports": [
                    {
                        "input": run["input"],
                        "extract_dir": run["extract_dir"],
                        "report": run["report"],
                    }
                    for run in baseline["unblob_runs"]
                ],
                "embedded_elf_reports": [
                    {
                        "sample_path": item["sample_path"],
                        "artifacts": item["artifacts"],
                    }
                    for item in embedded_elf_results
                ],
            },
            "raw_results": {
                "baseline": baseline["unblob_runs"],
                "family_reasoning": family,
                "ota_metadata": family_result.get("ota_metadata", {}),
                "payload_properties": family_result.get("payload_properties", {}),
                "payload_dump": family_result.get("payload_dump"),
                "embedded_elfs": [
                    {
                        "sample_path": item["sample_path"],
                        "summary": item["summary"],
                        "metadata": item["metadata"],
                        "legibility": item["legibility"],
                        "errors": item["errors"],
                    }
                    for item in embedded_elf_results
                ],
                "apk_decompilations": family_result.get("apk_decompilations", []),
                "apex_extractions": family_result.get("apex_extractions", []),
                "pkcs12_details": family_result.get("pkcs12_details", []),
                "avb_artifacts": family_result.get("avb_artifacts", []),
                "playbook_path": str(STATIC_BINARY_ANALYSIS_PLAYBOOK),
            },
            "summary": {
                "domains_count": len(findings["domains"]),
                "ips_count": len(findings["ips"]),
                "urls_count": len(findings["urls"]),
                "repo_urls_count": len(findings["repo_urls"]),
                "api_endpoints_count": len(findings["api_endpoints"]),
                "candidate_secrets_count": len(findings["candidate_secrets"]),
                "decoded_hits_count": len(findings["decoded_hits"]),
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
                "embedded_elfs_discovered": len(embedded_elf_files),
                "embedded_elfs_analyzed": len(embedded_elf_results),
                "partitions_count": len(family_result["partition_inventory"]),
                "filesystems_count": len([item for item in family_result["filesystem_inventory"] if item.get("status") == "success"]),
                "apk_count": len(family_result["apk_inventory"]),
                "apex_count": len(family_result["apex_inventory"]),
                "cert_keystore_count": len(family_result["cert_keystore_inventory"]),
                "active_validations_count": len(family_result["active_validations"]),
                "family_detected": family["family_detected"],
                "family_confidence": family["family_confidence"],
            },
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts: dict[str, str] = {}
        try:
            persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
            report["artifacts"].update(persisted_artifacts)
            _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        except Exception as exc:
            report["scan"]["errors"].append(f"persist_artifacts: {exc}")
            report["scan"]["ok"] = False
            report["scan"]["status"] = "partial_success"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        if persisted_artifacts:
            persisted_dir = Path(persisted_artifacts["persisted_dir"])
            persisted_report_path = Path(persisted_artifacts["persisted_report_path"])
            persisted_report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
            _write_persisted_readme(persisted_dir, report)
        return report
    except Exception as exc:
        return {
            "run_id": None,
            "artifact": {"path": blob_path, "type": "firmware", "project_name": project_name},
            "scan": {
                "status": "error",
                "ok": False,
                "tools_used": [
                    "unblob",
                    "file",
                    "readelf",
                    "objdump",
                    "rabin2",
                    "strings",
                    "regex_static",
                    "decode_pass",
                ],
                "notes": [],
                "errors": [str(exc)],
            },
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [],
                "repo_urls": [],
                "endpoints": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "artifacts": {},
            "raw_results": {},
            "summary": {
                "domains_count": 0,
                "ips_count": 0,
                "urls_count": 0,
                "repo_urls_count": 0,
                "api_endpoints_count": 0,
                "candidate_secrets_count": 0,
                "decoded_hits_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
                "embedded_elfs_discovered": 0,
                "embedded_elfs_analyzed": 0,
            },
        }


@mcp.tool()
def firmware_smoke_test(blob_path: str, project_name: str) -> dict[str, Any]:
    """Run firmware smoke test with unblob."""
    try:
        project_name = _require_project_name(project_name)
        blob = _resolve_file(blob_path)
        scanner_config = _load_runtime_scanner_config()
        _validate_lane_input(blob, "firmware_smoke_test", scanner_config)
        run_dir = _make_run_dir("firmware")
        unblob_report = run_dir / "unblob-report.json"

        result = _run(
            [
                "unblob",
                "-e",
                str(run_dir / "extract"),
                "--report",
                str(unblob_report),
                str(blob),
            ],
            timeout=1800,
        )
        report = {
            "run_id": run_dir.name,
            "artifact": {
                "path": str(blob),
                "type": "firmware",
                "hashes": {"sha256": _sha256(blob)},
                "package": None,
                "app_name": blob.stem,
            },
            "scan": {
                "status": "success" if result["ok"] else "partial_success",
                "ok": result["ok"],
                "tools_used": ["unblob"],
                "notes": [],
                "errors": []
                if result["ok"]
                else [str(result.get("error") or result.get("stderr") or result.get("stdout") or "tool failed")[:400]],
            },
            "result": result,
            "artifacts": {
                "run_dir": str(run_dir),
                "report": str(unblob_report),
            },
            "raw_results": {
                "report_json": _safe_json_load(unblob_report),
            },
            "summary": {
                "candidate_secrets_count": 0,
                "vulnerabilities_count": 0,
                "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
            },
        }
        _apply_results_metadata(report, project_name=project_name, config=scanner_config)
        _apply_analysis_outputs(run_dir, report)
        report_path = run_dir / "report.json"
        report["artifacts"]["report_path"] = str(report_path)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        persisted_artifacts = _persist_run_artifacts(run_dir, report, config=scanner_config)
        report["artifacts"].update(persisted_artifacts)
        _rewrite_persisted_analysis_paths(report, persisted_artifacts)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        Path(report["artifacts"]["persisted_report_path"]).write_text(
            json.dumps(report, indent=2, ensure_ascii=True),
            encoding="utf-8",
        )
        _write_persisted_readme(Path(report["artifacts"]["persisted_dir"]), report)
        return report
    except Exception as exc:
        return {"ok": False, "error": str(exc), "input": blob_path, "project_name": project_name}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
