from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scanner_mcp.config import (
    load_scanner_config,
    project_dir_name,
    result_type_dir_name,
    supported_extensions_for_lane,
    validate_supported_extension,
)
from scanner_mcp.results_store import annotate_report_metadata, persist_run_artifacts
import scanner_mcp.server as server


class ScannerConfigTest(unittest.TestCase):
    def test_load_scanner_config_merges_local_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "scanner.local.yaml"
            config_path.write_text(
                "\n".join(
                    [
                        "results_root: /tmp/custom-results",
                        "project_prefix: Scan_",
                        "result_type_dirs:",
                        "  apk: Mobile_Results",
                        "supported_extensions:",
                        "  apk_static_analysis:",
                        "    - .apk",
                        "    - .xapk",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            loaded = load_scanner_config(config_path)

            self.assertTrue(loaded["ok"])
            self.assertEqual(loaded["config"]["results_root"], "/tmp/custom-results")
            self.assertEqual(loaded["config"]["project_prefix"], "Scan_")
            self.assertEqual(loaded["config"]["result_type_dirs"]["apk"], "Mobile_Results")
            self.assertIn(".xapk", loaded["config"]["supported_extensions"]["apk_static_analysis"])

    def test_validate_supported_extension_rejects_unsupported_file(self) -> None:
        loaded = load_scanner_config()
        with self.assertRaisesRegex(ValueError, "unsupported_extension"):
            validate_supported_extension(Path("/tmp/sample.txt"), "apk_static_analysis", loaded["config"])

    def test_project_dir_and_result_type_dir_are_deterministic(self) -> None:
        config = load_scanner_config()["config"]
        self.assertEqual(project_dir_name("Acme Blue Team", config), "Project_Acme-Blue-Team")
        self.assertEqual(result_type_dir_name("firmware", config), "Firmware_Results")

    def test_persist_run_artifacts_uses_results_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            run_dir.mkdir()
            (run_dir / "report.json").write_text("{}", encoding="utf-8")
            report = {
                "run_id": "apk-deep-777",
                "artifact": {
                    "path": "/samples/demo.apk",
                    "type": "apk",
                    "app_name": "Demo Mobile",
                    "project_name": "Client Red Team",
                },
                "scan": {"status": "success"},
                "summary": {},
            }
            config = load_scanner_config()["config"]
            config["results_root"] = str(root / "ABA_SCANS")

            annotate_report_metadata(report, project_name="Client Red Team", config=config)
            persisted = persist_run_artifacts(run_dir, report, config=config)

            dest = Path(persisted["persisted_dir"])
            self.assertEqual(dest, root / "ABA_SCANS" / "Project_Client-Red-Team" / "APK_Results" / "Demo-Mobile")
            self.assertTrue((dest / "report.json").exists())

    def test_supported_extensions_for_lane(self) -> None:
        config = load_scanner_config()["config"]
        self.assertEqual(
            supported_extensions_for_lane("binary_smoke_test", config),
            [".appx", ".appxbundle", ".dll", ".exe", ".msi", ".msix", ".msixbundle"],
        )
        self.assertEqual(result_type_dir_name("msix", config), "MSIX_Results")

    def test_missing_project_name_returns_error(self) -> None:
        result = server.apk_smoke_test("/tmp/demo.apk", "")
        self.assertFalse(result["ok"])
        self.assertIn("project_name_required", result["error"])

    def test_persist_run_artifacts_fails_on_unwritable_results_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            run_dir.mkdir()
            (run_dir / "report.json").write_text("{}", encoding="utf-8")
            blocked = root / "blocked"
            blocked.write_text("not a directory", encoding="utf-8")
            report = {
                "run_id": "apk-deep-999",
                "artifact": {
                    "path": "/samples/demo.apk",
                    "type": "apk",
                    "app_name": "Demo",
                    "project_name": "Blocked Project",
                },
                "scan": {"status": "success"},
                "summary": {},
            }
            config = load_scanner_config()["config"]
            config["results_root"] = str(blocked)

            annotate_report_metadata(report, project_name="Blocked Project", config=config)
            with self.assertRaises(Exception):
                persist_run_artifacts(run_dir, report, config=config)


if __name__ == "__main__":
    unittest.main()
