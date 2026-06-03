from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scanner_mcp.server as server


class ServerMobSFTest(unittest.TestCase):
    def test_extract_mobsf_vulnerabilities(self) -> None:
        report_json = {
            "manifest_analysis": [
                {
                    "title": "Exported Activity",
                    "severity": "warning",
                    "description": "Activity is exported",
                    "file": "/tmp/AndroidManifest.xml",
                    "line": 20,
                }
            ]
        }
        findings = server._extract_mobsf_vulnerabilities(
            report_json,
            manifest_path=Path("/tmp/AndroidManifest.xml"),
            apk_path=Path("/tmp/app.apk"),
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "mobsf")
        self.assertEqual(findings[0]["severity"], "low")

    def test_extract_mobsf_manifest_level_finding_uses_manifest_evidence(self) -> None:
        title = "App can be installed on a vulnerable unpatched Android version 5.1-5.1.1, [minSdk=22]"
        report_json = {
            "appsec": {
                "title": title,
                "severity": "high",
                "description": "minSdk is lower than the currently supported Android baseline.",
            },
            "manifest_analysis": [
                {
                    "title": title,
                    "severity": "medium",
                    "description": "Same issue repeated from manifest analysis.",
                    "line": 1,
                }
            ],
        }
        findings = server._extract_mobsf_vulnerabilities(
            report_json,
            manifest_path=Path("/tmp/AndroidManifest.xml"),
            apk_path=Path("/tmp/app.apk"),
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence"][0]["path"], "/tmp/AndroidManifest.xml")

    def test_annotate_vulnerability_evidence_snippets_skips_binary_apk(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            apk_path = Path(tmpdir) / "app.apk"
            apk_path.write_bytes(b"PK\x03\x04\x00\x00assets/capacitor.config.json\x00\x00")
            vulnerabilities = [
                {
                    "rule_id": "mobsf.test",
                    "evidence": [
                        {
                            "path": str(apk_path),
                            "line": 1,
                            "surface": "mobsf_report",
                        }
                    ],
                }
            ]
            annotated = server._annotate_vulnerability_evidence_snippets(vulnerabilities)
            self.assertNotIn("snippet", annotated[0]["evidence"][0])

    def test_apk_static_analysis_degrades_when_mobsf_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            apk = root / "app.apk"
            apk.write_bytes(b"apk")
            run_dir = root / "run"
            run_dir.mkdir()
            jadx_dir = run_dir / "jadx"
            apktool_dir = run_dir / "apktool"
            jadx_dir.mkdir()
            apktool_dir.mkdir()
            (apktool_dir / "AndroidManifest.xml").write_text("<manifest />", encoding="utf-8")
            persisted_dir = run_dir / "persisted"
            persisted_dir.mkdir()

            baseline = {
                "results": {
                    "apkleaks": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
                    "jadx": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
                    "apktool": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
                },
                "apkleaks_report": run_dir / "apkleaks.json",
                "apkleaks_json": {},
                "jadx_dir": jadx_dir,
                "apktool_dir": apktool_dir,
                "grep_results": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
            }
            mobsf_failed = {
                "ok": False,
                "backend": {"mode": "docker"},
                "artifacts": {},
                "raw_results": {},
                "errors": ["api_key_missing"],
                "findings": {
                    "domains": [],
                    "urls": [],
                    "repo_urls": [],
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
            empty_regex = {
                "domains": [],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
            }

            with (
                patch.object(server, "_make_run_dir", return_value=run_dir),
                patch.object(server, "_run_apk_baseline", return_value=baseline),
                patch.object(server, "_extract_app_identity", return_value={"package": "com.example", "app_name": "Demo App"}),
                patch.object(server, "_run_mobsf_lane", return_value=mobsf_failed),
                patch.object(server, "_select_apk_scan_roots", return_value=[]),
                patch.object(server, "_write_include_paths_file", return_value=run_dir / "trufflehog-include-paths.txt"),
                patch.object(server, "_run_trufflehog_scan", return_value={"ok": True, "stdout": "", "stderr": "", "exit_code": 0}),
                patch.object(server, "_safe_jsonl_load", return_value=[]),
                patch.object(server, "_run_gitleaks_scan", return_value={"ok": True, "stdout": "", "stderr": "", "exit_code": 0}),
                patch.object(server, "_safe_json_load", return_value=[]),
                patch.object(server, "_extract_regex_findings", return_value=empty_regex),
                patch.object(server, "_extract_trufflehog_findings", return_value=[]),
                patch.object(server, "_extract_gitleaks_findings", return_value=[]),
                patch.object(server, "evaluate_android_vulnerabilities", return_value={"findings": [], "summary": {"vulnerabilities_count": 0, "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0}}}),
                patch.object(server, "_sha256", return_value="deadbeef"),
                patch.object(server, "_load_runtime_scanner_config", return_value={"results_root": str(root / "results"), "project_prefix": "Project_", "result_type_dirs": {"apk": "APK_Results"}, "supported_extensions": {"apk_static_analysis": [".apk"]}}),
                patch.object(
                    server,
                    "_generate_analysis_outputs",
                    return_value={
                        "analysis_json_path": str(run_dir / "analysis.json"),
                        "analysis_md_path": str(run_dir / "analysis.md"),
                    },
                ),
                patch.object(server, "_persist_run_artifacts", return_value={"persisted_dir": str(persisted_dir), "persisted_report_path": str(persisted_dir / "report.json")}),
            ):
                report = server.apk_static_analysis(str(apk), "Demo Project", enable_external_tools=True)

            self.assertEqual(report["scan"]["status"], "partial_success")
            self.assertIn("mobsf", report["scan"]["tools_used"])
            self.assertTrue(any(str(error).startswith("mobsf:") for error in report["scan"]["errors"]))
            self.assertEqual(report["summary"]["mobsf_findings_count"], 0)
            self.assertEqual(report["artifact"]["project_name"], "Demo Project")

    def test_apk_static_analysis_skips_mobsf_when_external_tools_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            apk = root / "app.apk"
            apk.write_bytes(b"apk")
            run_dir = root / "run"
            run_dir.mkdir()
            jadx_dir = run_dir / "jadx"
            apktool_dir = run_dir / "apktool"
            jadx_dir.mkdir()
            apktool_dir.mkdir()
            (apktool_dir / "AndroidManifest.xml").write_text("<manifest />", encoding="utf-8")
            persisted_dir = run_dir / "persisted"
            persisted_dir.mkdir()

            baseline = {
                "results": {
                    "apkleaks": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
                    "jadx": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
                    "apktool": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
                },
                "apkleaks_report": run_dir / "apkleaks.json",
                "apkleaks_json": {},
                "jadx_dir": jadx_dir,
                "apktool_dir": apktool_dir,
                "grep_results": {"ok": True, "stdout": "", "stderr": "", "exit_code": 0},
            }
            empty_regex = {
                "domains": [],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
            }

            with (
                patch.object(server, "_make_run_dir", return_value=run_dir),
                patch.object(server, "_run_apk_baseline", return_value=baseline),
                patch.object(server, "_extract_app_identity", return_value={"package": "com.example", "app_name": "Demo App"}),
                patch.object(server, "_run_mobsf_lane", side_effect=AssertionError("mobsf_should_not_run")),
                patch.object(server, "_select_apk_scan_roots", return_value=[]),
                patch.object(server, "_write_include_paths_file", return_value=run_dir / "trufflehog-include-paths.txt"),
                patch.object(server, "_run_trufflehog_scan", return_value={"ok": True, "stdout": "", "stderr": "", "exit_code": 0}),
                patch.object(server, "_safe_jsonl_load", return_value=[]),
                patch.object(server, "_run_gitleaks_scan", return_value={"ok": True, "stdout": "", "stderr": "", "exit_code": 0}),
                patch.object(server, "_safe_json_load", return_value=[]),
                patch.object(server, "_extract_regex_findings", return_value=empty_regex),
                patch.object(server, "_extract_trufflehog_findings", return_value=[]),
                patch.object(server, "_extract_gitleaks_findings", return_value=[]),
                patch.object(server, "evaluate_android_vulnerabilities", return_value={"findings": [], "summary": {"vulnerabilities_count": 0, "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0}}}),
                patch.object(server, "_sha256", return_value="deadbeef"),
                patch.object(server, "_load_runtime_scanner_config", return_value={"results_root": str(root / "results"), "project_prefix": "Project_", "result_type_dirs": {"apk": "APK_Results"}, "supported_extensions": {"apk_static_analysis": [".apk"]}}),
                patch.object(
                    server,
                    "_generate_analysis_outputs",
                    return_value={
                        "analysis_json_path": str(run_dir / "analysis.json"),
                        "analysis_md_path": str(run_dir / "analysis.md"),
                    },
                ),
                patch.object(server, "_persist_run_artifacts", return_value={"persisted_dir": str(persisted_dir), "persisted_report_path": str(persisted_dir / "report.json")}),
            ):
                report = server.apk_static_analysis(str(apk), "Demo Project", enable_external_tools=False)

            self.assertEqual(report["scan"]["status"], "success")
            self.assertNotIn("mobsf", report["scan"]["tools_used"])
            self.assertFalse(any(str(error).startswith("mobsf:") for error in report["scan"]["errors"]))
            self.assertIn("omitio MobSF", " ".join(report["scan"]["notes"]))
            self.assertFalse(report["artifact"]["external_tools_enabled"])


if __name__ == "__main__":
    unittest.main()
