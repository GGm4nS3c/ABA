from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path


APK_HINT_TOKENS = {
    "apk",
    "android",
    "aab",
    "mobile app",
    "app movil",
    "aplicacion movil",
}

FIRMWARE_HINT_TOKENS = {
    "firmware",
    "router",
    "ont",
    "onu",
    "modem",
    "cpe",
    "rdkb",
    "openwrt",
    "bootloader",
    "imagen del equipo",
}

ELF_HINT_TOKENS = {
    "elf",
    "linux",
    "uclibc",
    "daemon",
    "agent",
    "agente",
    "shared object",
}

BINARY_HINT_TOKENS = {
    "windows",
    "exe",
    "dll",
    "msi",
    "msix",
    "appx",
    "pe",
}

FIRMWARE_CONTEXT_TOKENS = {
    "stb",
    "set top box",
    "android tv",
    "deco",
    "ota",
}

APK_MARKERS = {
    "androidmanifest.xml",
    "classes.dex",
    "resources.arsc",
}

FIRMWARE_ARCHIVE_MARKERS = (
    "rootfs",
    "squashfs",
    "jffs2",
    "uboot",
    "u-boot",
    "kernel",
    "etc/",
    "usr/",
    "sbin/",
    "bin/",
    "lib/",
)

ELF_EXTENSIONS = (".elf", ".so", ".ko")
PE_EXTENSIONS = (".exe", ".dll", ".msi")
MSIX_EXTENSIONS = (".msix", ".appx", ".msixbundle", ".appxbundle")
MSIX_PACKAGE_MARKERS = {
    "appxmanifest.xml",
    "appxblockmap.xml",
    "appxsignature.p7x",
}
MSIX_BUNDLE_MANIFEST = "appxmetadata/appxbundlemanifest.xml"


def _normalized_hint(text: str | None) -> str:
    return " ".join(str(text or "").strip().lower().split())


def _artifact_type_from_hint(text: str | None) -> str | None:
    hint = _normalized_hint(text)
    if not hint:
        return None
    if any(token in hint for token in APK_HINT_TOKENS):
        return "apk"
    if any(token in hint for token in FIRMWARE_HINT_TOKENS):
        return "firmware"
    if any(token in hint for token in ELF_HINT_TOKENS):
        return "elf"
    if any(token in hint for token in BINARY_HINT_TOKENS):
        return "binary"
    return None


def classify_artifact_context(text: str | None) -> str | None:
    hint = _normalized_hint(text)
    if not hint:
        return None
    if any(token in hint for token in FIRMWARE_CONTEXT_TOKENS):
        return "firmware"
    return _artifact_type_from_hint(hint)


def _read_head(path: Path, size: int = 4096) -> bytes:
    try:
        return path.read_bytes()[:size]
    except Exception:
        return b""


def _looks_like_elf(head: bytes) -> bool:
    return head.startswith(b"\x7fELF")


def _looks_like_pe(head: bytes) -> bool:
    return head.startswith(b"MZ")


def _classify_zip(path: Path) -> str | None:
    if not zipfile.is_zipfile(path):
        return None
    try:
        with zipfile.ZipFile(path) as archive:
            archive_names = archive.namelist()
            names = [name.lower() for name in archive_names[:400]]
            package_names = {name.lower().strip("/") for name in archive_names}
    except Exception:
        return None
    suffix = path.suffix.lower()
    if MSIX_BUNDLE_MANIFEST in package_names:
        return "msixbundle" if suffix == ".msixbundle" else "appxbundle"
    if "appxmanifest.xml" in package_names and (
        "[content_types].xml" in package_names
        or any(marker in package_names for marker in MSIX_PACKAGE_MARKERS - {"appxmanifest.xml"})
    ):
        return "msix" if suffix == ".msix" else "appx"
    if any(name.rsplit("/", 1)[-1] in APK_MARKERS for name in names):
        return "apk"
    if any(name.endswith(".dex") for name in names):
        return "apk"
    if _looks_like_firmware_archive(names):
        return "firmware"
    return None


def _classify_tar(path: Path) -> str | None:
    if not tarfile.is_tarfile(path):
        return None
    try:
        with tarfile.open(path, "r:*") as archive:
            names = [member.name.lower() for member in archive.getmembers()[:400] if member.name]
    except Exception:
        return None
    if any(name.rsplit("/", 1)[-1] in APK_MARKERS for name in names):
        return "apk"
    if _looks_like_firmware_archive(names):
        return "firmware"
    return None


def _looks_like_firmware_archive(names: list[str]) -> bool:
    if not names:
        return False
    if any(marker in name for name in names for marker in FIRMWARE_ARCHIVE_MARKERS):
        return True
    shared_objects = sum(1 for name in names if any(name.endswith(ext) for ext in ELF_EXTENSIONS))
    config_like = sum(1 for name in names if name.endswith((".pem", ".key", ".crt", ".conf", ".ini", ".cfg", ".xml", ".dat")))
    root_binaries = sum(
        1
        for name in names
        if "/" not in name.strip("/")
        and not Path(name).suffix
        and not name.endswith("/")
        and name not in {"readme", "license"}
    )
    return shared_objects >= 1 and (config_like >= 1 or root_binaries >= 1)


def classify_artifact_content(path: Path, artifact_context: str | None = None) -> str | None:
    head = _read_head(path)
    if _looks_like_elf(head):
        return "elf"
    if _looks_like_pe(head):
        return "binary"

    archive_kind = _classify_zip(path) or _classify_tar(path)
    if archive_kind:
        return archive_kind

    suffixes = "".join(path.suffixes).lower()
    if suffixes.endswith(".apk"):
        return "apk"
    if any(suffixes.endswith(ext) for ext in (".bin", ".img", ".fw", ".tar", ".tar.gz", ".tgz", ".zip")):
        return "firmware"
    if any(suffixes.endswith(ext) for ext in ELF_EXTENSIONS):
        return "elf"
    if any(suffixes.endswith(ext) for ext in MSIX_EXTENSIONS):
        return suffixes.rsplit(".", 1)[-1]
    if any(suffixes.endswith(ext) for ext in PE_EXTENSIONS):
        return "binary"
    return classify_artifact_context(artifact_context)
