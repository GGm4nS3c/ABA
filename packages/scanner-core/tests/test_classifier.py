from __future__ import annotations

import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from scanner_core.classifier import classify_artifact_content
from scanner_core.legacy import infer_artifact_type


class ArtifactClassifierTest(unittest.TestCase):
    def test_classifies_apk_by_zip_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "demo.bin"
            with zipfile.ZipFile(target, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest/>")
                archive.writestr("classes.dex", b"dex\n035")
            self.assertEqual(classify_artifact_content(target), "apk")

    def test_classifies_msix_by_package_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "demo.msix"
            with zipfile.ZipFile(target, "w") as archive:
                archive.writestr("[Content_Types].xml", "<Types/>")
                archive.writestr("AppxManifest.xml", "<Package/>")
                archive.writestr("AppxBlockMap.xml", "<BlockMap/>")
            self.assertEqual(classify_artifact_content(target), "msix")
            self.assertEqual(infer_artifact_type(target), ("msix", "binary_smoke_test"))

    def test_classifies_appx_bundle_by_manifest_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "demo.appxbundle"
            with zipfile.ZipFile(target, "w") as archive:
                archive.writestr("[Content_Types].xml", "<Types/>")
                archive.writestr("AppxMetadata/AppxBundleManifest.xml", "<Bundle/>")
            self.assertEqual(classify_artifact_content(target), "appxbundle")
            self.assertEqual(infer_artifact_type(target), ("appxbundle", "binary_smoke_test"))

    def test_classifies_msix_when_manifest_is_after_large_payload_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "large.msix"
            with zipfile.ZipFile(target, "w") as archive:
                for index in range(450):
                    archive.writestr(f"Assets/item-{index}.dat", b"x")
                archive.writestr("[Content_Types].xml", "<Types/>")
                archive.writestr("AppxManifest.xml", "<Package/>")
            self.assertEqual(classify_artifact_content(target), "msix")

    def test_classifies_firmware_by_tar_contents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "agent.tar.gz"
            with tarfile.open(target, "w:gz") as archive:
                for name, payload in {
                    "beegol-agent/ba": b"#!/bin/sh",
                    "beegol-agent/ca.pem": b"pem",
                    "beegol-agent/lib/beegol_libssl.so.1.1": b"so",
                }.items():
                    info = tarfile.TarInfo(name=name)
                    info.size = len(payload)
                    archive.addfile(info, fileobj=io.BytesIO(payload))
            self.assertEqual(classify_artifact_content(target), "firmware")

    def test_classifies_elf_by_magic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample"
            target.write_bytes(b"\x7fELF" + b"\x00" * 64)
            self.assertEqual(classify_artifact_content(target), "elf")

    def test_classifies_from_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "artifact.unknown"
            target.write_bytes(b"abc")
            self.assertEqual(
                classify_artifact_content(target, "binario que se ejecuta en la ONT para captura de stats"),
                "firmware",
            )

    def test_analysis_context_reinforces_ambiguous_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "artifact.unknown"
            target.write_bytes(b"abc")
            artifact_type, lane_name = infer_artifact_type(
                target,
                analysis_context="firmware stb android 14 entel",
            )
            self.assertEqual(artifact_type, "firmware")
            self.assertEqual(lane_name, "firmware_static_analysis")

    def test_analysis_context_does_not_override_strong_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "demo.apk"
            with zipfile.ZipFile(target, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest/>")
                archive.writestr("classes.dex", b"dex\n035")
            artifact_type, lane_name = infer_artifact_type(
                target,
                analysis_context="firmware stb android 14 entel",
            )
            self.assertEqual(artifact_type, "apk")
            self.assertEqual(lane_name, "apk_static_analysis")


if __name__ == "__main__":
    unittest.main()
