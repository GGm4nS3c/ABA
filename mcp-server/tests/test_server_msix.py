from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import scanner_mcp.server as server


MSIX_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<Package
    xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
    xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities">
  <Identity Name="Vendor.Demo" Publisher="CN=Vendor" Version="1.2.3.4" ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>Demo Desktop</DisplayName>
    <PublisherDisplayName>Vendor</PublisherDisplayName>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.22621.0" />
  </Dependencies>
  <Applications>
    <Application Id="App" Executable="Demo.exe" EntryPoint="Windows.FullTrustApplication" />
  </Applications>
  <Capabilities>
    <Capability Name="internetClient" />
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
</Package>
"""


class WindowsPackageAnalysisTest(unittest.TestCase):
    def test_analyze_msix_extracts_manifest_capabilities_and_pe_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sample = root / "demo.msix"
            run_dir = root / "run"
            run_dir.mkdir()
            with zipfile.ZipFile(sample, "w") as archive:
                archive.writestr("[Content_Types].xml", "<Types/>")
                archive.writestr("AppxManifest.xml", MSIX_MANIFEST)
                archive.writestr(
                    "AppxBlockMap.xml",
                    '<BlockMap HashMethod="http://www.w3.org/2001/04/xmlenc#sha256"><File Name="Demo.exe"><Block Hash="AA==" /></File></BlockMap>',
                )
                archive.writestr("Demo.exe", b"MZ" + b"\x00" * 128)

            def fake_tool(tool_name: str, command: list[str], **_: object) -> dict[str, object]:
                stdout = "PE32+ executable" if tool_name == "file" else "{}"
                return {"ok": True, "exit_code": 0, "stdout": stdout, "stderr": "", "command": command}

            with patch.object(server, "_run_optional_tool", side_effect=fake_tool), patch.object(
                server, "_capa_rules_dir", return_value=None
            ):
                result = server._analyze_windows_package(sample, run_dir)

            self.assertEqual(result["status"], "success")
            self.assertEqual(result["manifests"][0]["identity"]["Name"], "Vendor.Demo")
            self.assertTrue(result["manifests"][0]["full_trust_requested"])
            self.assertEqual(
                {item["name"] for item in result["manifests"][0]["capabilities"]},
                {"internetClient", "runFullTrust"},
            )
            self.assertEqual(result["summary"]["pe_count"], 1)
            self.assertEqual(result["summary"]["pe_deep_analyzed_count"], 1)
            self.assertTrue(Path(result["analysis_path"]).exists())

    def test_msix_materializes_as_zip(self) -> None:
        policy = {"enabled_container_types": ["zip", "tar", "msi", "cab"]}
        self.assertEqual(server._is_supported_materialization_container(Path("demo.msix"), policy), "zip")
        self.assertEqual(server._is_supported_materialization_container(Path("demo.appxbundle"), policy), "zip")

    def test_zip_materialization_rejects_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sample = root / "unsafe.msix"
            output = root / "output"
            output.mkdir()
            symlink = zipfile.ZipInfo("linked.exe")
            symlink.create_system = 3
            symlink.external_attr = 0o120777 << 16
            with zipfile.ZipFile(sample, "w") as archive:
                archive.writestr("safe/App.exe", b"MZ")
                archive.writestr("../escaped.txt", b"unsafe")
                archive.writestr(symlink, "safe/App.exe")

            extracted, consumed, error = server._extract_zip_materialized(
                sample,
                output,
                max_file_size=1024,
                remaining_budget=4096,
            )

            self.assertEqual([name for name, _ in extracted], ["safe/App.exe"])
            self.assertEqual(consumed, 2)
            self.assertEqual(error, "unsafe_archive_members_skipped:2")
            self.assertFalse((root / "escaped.txt").exists())
            self.assertFalse((output / "linked.exe").exists())


if __name__ == "__main__":
    unittest.main()
