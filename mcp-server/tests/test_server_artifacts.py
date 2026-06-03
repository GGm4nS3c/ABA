from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_mcp.server import (
    _compact_path_rewrite_map,
    _persist_run_artifacts,
    _rewrite_object_paths,
    _rewrite_persisted_analysis_paths,
    _secret_scan_inventory,
)


class PersistRunArtifactsTest(unittest.TestCase):
    def test_persist_run_artifacts_uses_app_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            run_dir.mkdir()
            (run_dir / "report.json").write_text("{}", encoding="utf-8")
            (run_dir / "jadx").mkdir()
            (run_dir / "apktool").mkdir()
            report = {
                "run_id": "apk-deep-001",
                "artifact": {
                    "path": "/samples/aloha.apk",
                    "type": "apk",
                    "package": "com.example.aloha",
                    "app_name": "Aloha Mobile",
                    "project_name": "Demo Team",
                },
                "scan": {
                    "status": "partial_success",
                },
                "summary": {
                    "vulnerabilities_count": 2,
                    "candidate_secrets_count": 1,
                },
            }

            persisted = _persist_run_artifacts(run_dir, report, artifacts_root=root / "artifacts")

            dest = Path(persisted["persisted_dir"])
            self.assertEqual(dest.name, "Aloha-Mobile")
            self.assertEqual(dest.parent.name, "APK_Results")
            self.assertEqual(dest.parent.parent.name, "Project_Demo-Team")
            self.assertTrue((dest / "report.json").exists())
            self.assertTrue((dest / "readable" / "jadx").exists())
            self.assertTrue((dest / "readable" / "apktool").exists())
            readme = (dest / "README.md").read_text(encoding="utf-8")
            self.assertIn("Project: Demo Team", readme)
            self.assertIn("Source APK: /samples/aloha.apk", readme)
            self.assertIn("Vulnerabilities: 2", readme)

    def test_persist_run_artifacts_falls_back_to_apk_stem(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            run_dir.mkdir()
            source_report = {"ok": True}
            (run_dir / "report.json").write_text(json.dumps(source_report), encoding="utf-8")
            report = {
                "run_id": "apk-deep-002",
                "artifact": {
                    "path": "/samples/demo-release.apk",
                    "type": "apk",
                    "package": "com.example.demo",
                    "app_name": None,
                    "project_name": "Default Case",
                },
                "scan": {
                    "status": "success",
                },
                "summary": {},
            }

            persisted = _persist_run_artifacts(run_dir, report, artifacts_root=root / "artifacts")

            dest = Path(persisted["persisted_dir"])
            self.assertEqual(dest.name, "demo-release")
            self.assertEqual(dest.parent.name, "APK_Results")
            self.assertEqual(dest.parent.parent.name, "Project_Default-Case")
            copied_report = json.loads((dest / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(copied_report, source_report)

    def test_persist_run_artifacts_reconstructs_firmware_rootfs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            apk_path = run_dir / "android-ota" / "mnt" / "system" / "system" / "priv-app" / "Entel_Launcher" / "Entel_Launcher.apk"
            elf_path = run_dir / "android-ota" / "embedded-elf" / "00-demo" / "strings.txt"
            apk_path.parent.mkdir(parents=True, exist_ok=True)
            elf_path.parent.mkdir(parents=True, exist_ok=True)
            apk_path.write_text("apk", encoding="utf-8")
            elf_path.write_text("elf", encoding="utf-8")
            (run_dir / "report.json").write_text("{}", encoding="utf-8")
            (run_dir / "run.log").write_text("log", encoding="utf-8")
            report = {
                "run_id": "firmware-deep-001",
                "artifact": {
                    "path": "/samples/entel.zip",
                    "type": "firmware",
                    "app_name": "entel_diw252v",
                    "project_name": "Entel TV",
                },
                "scan": {"status": "success"},
                "summary": {},
            }

            persisted = _persist_run_artifacts(run_dir, report, artifacts_root=root / "artifacts")

            dest = Path(persisted["persisted_dir"])
            self.assertTrue(
                (dest / "readable" / "rootfs" / "system" / "priv-app" / "Entel_Launcher" / "Entel_Launcher.apk").exists()
            )
            self.assertTrue(
                (dest / "script-results" / "tool-outputs" / "android-ota" / "embedded-elf" / "00-demo" / "strings.txt").exists()
            )
            self.assertTrue((dest / "persisted-path-map.json").exists())

    def test_rewrite_persisted_analysis_paths_repoints_tmp_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            source_apk = run_dir / "android-ota" / "mnt" / "system" / "system" / "priv-app" / "Entel_Launcher" / "Entel_Launcher.apk"
            source_txt = run_dir / "android-ota" / "embedded-elf" / "00-demo" / "strings.txt"
            source_apk.parent.mkdir(parents=True, exist_ok=True)
            source_txt.parent.mkdir(parents=True, exist_ok=True)
            source_apk.write_text("apk", encoding="utf-8")
            source_txt.write_text("elf", encoding="utf-8")
            (run_dir / "report.json").write_text("{}", encoding="utf-8")
            report = {
                "artifact": {
                    "path": "/samples/entel.zip",
                    "type": "firmware",
                    "app_name": "entel_diw252v",
                    "project_name": "Entel TV",
                },
                "scan": {"status": "success"},
                "findings": {
                    "vulnerabilities": [
                        {
                            "rule_id": "demo.rule",
                            "evidence": [{"path": str(source_txt), "line": 1}],
                        }
                    ]
                },
                "apk_inventory": [{"path": str(source_apk), "relative_path": "android-ota/mnt/system/system/priv-app/Entel_Launcher/Entel_Launcher.apk"}],
                "analysis": {
                    "findings_report": [
                        {
                            "title": "APK descubierta",
                            "locations": [{"path": str(source_apk), "line": 1, "surface": "filesystem"}],
                        }
                    ]
                },
                "artifacts": {"run_dir": str(run_dir)},
            }
            persisted = _persist_run_artifacts(run_dir, report, artifacts_root=root / "artifacts")

            def fake_generate(run_path: Path, current_report: dict[str, object]) -> dict[str, str]:
                current_report["analysis"] = {
                    "findings_report": [
                        {
                            "title": "APK descubierta",
                            "locations": [
                                {
                                    "path": str(
                                        run_path
                                        / "rootfs"
                                        / "system"
                                        / "priv-app"
                                        / "Entel_Launcher"
                                        / "Entel_Launcher.apk"
                                    ),
                                    "line": 1,
                                    "surface": "filesystem",
                                }
                            ],
                        }
                    ],
                    "interesting_files": [
                        {
                            "path": str(
                                run_path
                                / "rootfs"
                                / "system"
                                / "priv-app"
                                / "Entel_Launcher"
                                / "Entel_Launcher.apk"
                            )
                        }
                    ],
                }
                (run_path / "analysis.json").write_text(json.dumps(current_report["analysis"]), encoding="utf-8")
                (run_path / "analysis.md").write_text("ok", encoding="utf-8")
                return {
                    "analysis_json_path": str(run_path / "analysis.json"),
                    "analysis_md_path": str(run_path / "analysis.md"),
                }

            with patch("scanner_mcp.server._generate_analysis_outputs", side_effect=fake_generate):
                _rewrite_persisted_analysis_paths(report, persisted)

            self.assertNotIn("/tmp/scanner-mcp", json.dumps(report))
            self.assertIn(
                str(
                    Path(persisted["persisted_dir"])
                    / "readable"
                    / "rootfs"
                    / "system"
                    / "priv-app"
                    / "Entel_Launcher"
                    / "Entel_Launcher.apk"
                ),
                json.dumps(report),
            )
            self.assertEqual(
                report["apk_inventory"][0]["relative_path"],
                "readable/rootfs/system/priv-app/Entel_Launcher/Entel_Launcher.apk",
            )
            self.assertIn("observable_raw_paths", report["artifacts"])
            self.assertEqual(
                report["artifacts"]["observable_summary_path"],
                str(Path(persisted["persisted_dir"]) / "script-results" / "observables" / "summary.json"),
            )

    def test_rewrite_object_paths_compacts_large_redundant_maps(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            source_root = root / "run"
            destination_root = root / "persisted"
            path_map = {
                str(source_root): str(destination_root),
                str(source_root / "jadx"): str(destination_root / "readable" / "jadx"),
                str(source_root / "apktool"): str(destination_root / "readable" / "apktool"),
                str(source_root / "apkleaks.json"): str(
                    destination_root / "script-results" / "tool-outputs" / "apkleaks.json"
                ),
            }
            for index in range(5000):
                path_map[str(source_root / "jadx" / "sources" / f"Class{index}.java")] = str(
                    destination_root / "readable" / "jadx" / "sources" / f"Class{index}.java"
                )
                path_map[str(source_root / "apktool" / "smali" / f"Class{index}.smali")] = str(
                    destination_root / "readable" / "apktool" / "smali" / f"Class{index}.smali"
                )

            compact = _compact_path_rewrite_map(path_map)
            self.assertLess(len(compact), 10)

            payload = {
                "path": str(source_root / "jadx" / "sources" / "Class4999.java"),
                "command": (
                    f"scan {source_root / 'apkleaks.json'} "
                    f"and {source_root / 'apktool' / 'smali' / 'Class12.smali'}"
                ),
                "unrelated": "no path here",
            }
            _rewrite_object_paths(payload, path_map)

            self.assertEqual(
                payload["path"],
                str(destination_root / "readable" / "jadx" / "sources" / "Class4999.java"),
            )
            self.assertIn(
                str(destination_root / "script-results" / "tool-outputs" / "apkleaks.json"),
                payload["command"],
            )
            self.assertIn(
                str(destination_root / "readable" / "apktool" / "smali" / "Class12.smali"),
                payload["command"],
            )
            self.assertEqual(payload["unrelated"], "no path here")

    def test_apk_secret_scan_inventory_uses_scan_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            base_dir = root / "persisted"
            app_root = base_dir / "readable" / "jadx" / "sources" / "com" / "example" / "app"
            library_root = base_dir / "readable" / "jadx" / "sources" / "kotlin" / "collections"
            app_root.mkdir(parents=True)
            library_root.mkdir(parents=True)
            (app_root / "ApiClient.java").write_text("https://api.example.test", encoding="utf-8")
            (library_root / "Arrays.java").write_text("library noise", encoding="utf-8")
            report = {"artifacts": {"scan_roots": [str(app_root)]}}

            inventory = _secret_scan_inventory(base_dir, "apk", report=report)

            relative_paths = {item["relative_path"] for item in inventory}
            self.assertEqual(relative_paths, {"readable/jadx/sources/com/example/app/ApiClient.java"})


if __name__ == "__main__":
    unittest.main()
