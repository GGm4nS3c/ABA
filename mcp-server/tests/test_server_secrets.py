from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_mcp.server import (
    _annotate_vulnerability_evidence_snippets,
    _build_observable_inventory,
    _collect_cert_keystore_inventory,
    _extract_text_blob_findings,
    _extract_gitleaks_findings,
    _format_tool_failure,
    _merge_candidate_secret_findings,
    _persist_observable_raw_outputs,
    _run_materialization_phase,
    _run,
    _run_exhaustive_secret_scan,
    _run_jadx_with_recovery,
    _run_trufflehog_scan,
    _select_apk_scan_roots,
)


class SecretDetectorsTest(unittest.TestCase):
    def test_run_reports_missing_executable_without_raising(self) -> None:
        result = _run(["__scanner_missing_tool__", "--version"])

        self.assertFalse(result["ok"])
        self.assertIsNone(result["exit_code"])
        self.assertIn("missing executable", result["error"])

    def test_trufflehog_command_does_not_use_gitleaks_decode_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            scan_root = root / "scan"
            scan_root.mkdir()
            output_path = root / "trufflehog.jsonl"
            include_paths = root / "include.txt"
            include_paths.write_text(".*\\.txt$\n", encoding="utf-8")

            with patch("scanner_mcp.server._run_full") as run_full:
                run_full.return_value = {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
                result = _run_trufflehog_scan([scan_root], output_path, include_paths)

        command = result["command"]
        self.assertIn("--filter-unverified", command)
        self.assertIn("--force-skip-binaries", command)
        self.assertNotIn("--max-decode-depth=3", command)
        self.assertNotIn("--max-decode-depth", command)

    def test_format_tool_failure_summarizes_jadx_progress_noise(self) -> None:
        message = _format_tool_failure(
            "jadx",
            {
                "ok": False,
                "exit_code": 1,
                "stdout": "",
                "stderr": (
                    "INFO  - loading ...\n"
                    "INFO  - processing ...\n"
                    "INFO  - progress: 2319 of 12161 (19%)\n"
                ),
            },
        )
        self.assertIn("jadx no completó", message)
        self.assertNotIn("progress:", message)

    def test_run_jadx_with_recovery_marks_fallback_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            apk = root / "demo.apk"
            apk.write_bytes(b"apk")

            def fake_logged_tool(command, *, log_path, cwd=None, timeout=300):
                output_dir = Path(command[command.index("-d") + 1])
                (output_dir / "sources").mkdir(parents=True, exist_ok=True)
                (output_dir / "sources" / "Example.java").write_text("class Example {}\n", encoding="utf-8")
                if "--decompilation-mode" in command:
                    return (
                        {
                            "command": command,
                            "ok": True,
                            "exit_code": 0,
                            "stdout": "",
                            "stderr": "",
                            "log_path": str(log_path),
                        },
                        "",
                    )
                text = (
                    "ERROR - 21 errors occurred in following nodes:\n"
                    "ERROR -   Method: demo.Bad.run():void\n"
                    "ERROR - finished with errors, count: 21\n"
                )
                return (
                    {
                        "command": command,
                        "ok": False,
                        "exit_code": 3,
                        "stdout": text,
                        "stderr": "",
                        "log_path": str(log_path),
                    },
                    text,
                )

            with patch("scanner_mcp.server._run_logged_tool", side_effect=fake_logged_tool):
                result = _run_jadx_with_recovery(apk, root, root / "jadx")

        self.assertTrue(result["ok"])
        self.assertTrue(result["recovered_by_fallback"])
        self.assertEqual(result["primary_exit_code"], 3)
        self.assertEqual(result["jadx_diagnostics"]["primary"]["errors_count"], 21)
        self.assertTrue(result["jadx_diagnostics"]["fallback"]["ok"])
        self.assertTrue(result["warnings"])

    def test_extract_gitleaks_findings(self) -> None:
        findings = _extract_gitleaks_findings(
            [
                {
                    "RuleID": "aws-access-token",
                    "Description": "AWS key",
                    "StartLine": 12,
                    "Secret": "AKIAABCDEFGHIJKLMNOP",
                    "File": "/tmp/sample.txt",
                    "Fingerprint": "/tmp/sample.txt:aws-access-token:12",
                }
            ]
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "gitleaks")
        self.assertEqual(findings[0]["kind"], "aws-access-token")
        self.assertEqual(findings[0]["location"]["line"], 12)

    def test_merge_candidate_secret_findings_dedupes_by_kind_and_value(self) -> None:
        merged = _merge_candidate_secret_findings(
            [
                {
                    "kind": "aws_access_key_id",
                    "value": "AKIAABCDEFGHIJKLMNOP",
                    "source": "trufflehog",
                    "confidence": "medium",
                }
            ],
            [
                {
                    "kind": "aws_access_key_id",
                    "value": "AKIAABCDEFGHIJKLMNOP",
                    "source": "regex_static",
                    "confidence": "medium",
                }
            ],
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["source"], "trufflehog")
        self.assertEqual(sorted(merged[0]["sources"]), ["regex_static", "trufflehog"])

    def test_extract_gitleaks_findings_filters_generic_noise(self) -> None:
        findings = _extract_gitleaks_findings(
            [
                {
                    "RuleID": "generic-api-key",
                    "Description": "Generic API key",
                    "StartLine": 9,
                    "Secret": "Lkotlin/sequences/Sequence",
                    "File": "/tmp/noise.txt",
                }
            ]
        )
        self.assertEqual(findings, [])

    def test_annotate_vulnerability_evidence_snippets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "WeakCrypto.java"
            path.write_text(
                "\n".join(
                    [
                        "public class WeakCrypto {",
                        '  private static final String KEY = "49u5gh249gh24985ghf429gh4ch8f23f";',
                        "  void run() {",
                        '    new SecretKeySpec(KEY.getBytes(), "AES");',
                        "  }",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            annotated = _annotate_vulnerability_evidence_snippets(
                [
                    {
                        "rule_id": "android.hardcoded_crypto_key",
                        "title": "Hardcoded cryptographic material",
                        "evidence": [
                            {"path": str(path), "line": 4, "surface": "java_text", "match": "SecretKeySpec("}
                        ],
                    }
                ]
            )

        snippet = annotated[0]["evidence"][0]["snippet"]
        self.assertEqual(snippet["focus_line"], 4)
        self.assertIn("SecretKeySpec(KEY.getBytes(), \"AES\")", snippet["text"])

    def test_select_apk_scan_roots_includes_resource_values_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            jadx_dir = root / "jadx"
            apktool_dir = root / "apktool"
            (jadx_dir / "resources" / "res" / "values").mkdir(parents=True, exist_ok=True)
            (apktool_dir / "res" / "values").mkdir(parents=True, exist_ok=True)
            (apktool_dir / "res" / "xml").mkdir(parents=True, exist_ok=True)
            (apktool_dir / "AndroidManifest.xml").write_text("<manifest />", encoding="utf-8")
            roots = _select_apk_scan_roots(jadx_dir, apktool_dir, "com.example")

        root_strings = {str(path) for path in roots}
        self.assertIn(str(jadx_dir / "resources" / "res" / "values"), root_strings)
        self.assertIn(str(apktool_dir / "res" / "values"), root_strings)

    def test_exhaustive_secret_scan_promotes_google_config_from_apk_resources(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            strings_path = root / "readable" / "apktool" / "res" / "values" / "strings.xml"
            strings_path.parent.mkdir(parents=True, exist_ok=True)
            strings_path.write_text(
                "\n".join(
                    [
                        "<resources>",
                        '<string name="google_api_key">AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw</string>',
                        '<string name="default_web_client_id">549547649287-dni23d1786l3750aa1t9e11hc40l4tpn.apps.googleusercontent.com</string>',
                        "</resources>",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            result = _run_exhaustive_secret_scan(
                root,
                artifact_type="apk",
                report={"artifacts": {}, "findings": {}},
            )

        kinds = {item["kind"] for item in result["findings"]["candidate_secrets"]}
        self.assertIn("google_api_key", kinds)
        self.assertIn("google_cloud_platform_oauth", kinds)
        self.assertEqual(result["secret_scan_coverage"]["uncovered_files"], 0)
        self.assertEqual(result["file_inventory"][0]["coverage_status"], "analyzed")

    def test_exhaustive_secret_scan_finds_secrets_in_binary_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            binary_path = root / "libdemo.so"
            binary_path.write_bytes(
                b"\x7fELF" + b"\x00" * 16 + b"https://registry.demo.example/api/v1\x00AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw\x00"
            )

            result = _run_exhaustive_secret_scan(
                root,
                artifact_type="elf",
                report={"artifacts": {}, "findings": {}},
            )

        values = {item["value"] for item in result["findings"]["candidate_secrets"]}
        self.assertIn("AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw", values)
        self.assertEqual(result["secret_scan_coverage"]["uncovered_files"], 0)
        self.assertEqual(result["file_inventory"][0]["coverage_status"], "analyzed")

    def test_exhaustive_secret_scan_records_blocked_pkcs12(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            p12_path = root / "client.p12"
            p12_path.write_bytes(b"not-a-real-p12")

            with patch(
                "scanner_mcp.server._run_optional_tool",
                return_value={"ok": False, "error": "pkcs12_password_required", "stderr": "", "stdout": ""},
            ):
                result = _run_exhaustive_secret_scan(
                    root,
                    artifact_type="firmware",
                    report={"artifacts": {}, "findings": {}},
                )

        self.assertTrue(result["blocked_items"])
        self.assertTrue(any(item["reason"] == "pkcs12_password_required" for item in result["blocked_items"]))
        self.assertEqual(result["secret_scan_coverage"]["uncovered_files"], 0)

    def test_materialization_phase_extracts_nested_zip_and_records_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            archive_dir = root / "bundle"
            archive_dir.mkdir(parents=True, exist_ok=True)
            payload_dir = archive_dir / "payload"
            payload_dir.mkdir(parents=True, exist_ok=True)
            (payload_dir / "config.ini").write_text("username=demo\n", encoding="utf-8")
            archive_path = root / "payload.zip"

            import zipfile

            with zipfile.ZipFile(archive_path, "w") as bundle:
                bundle.write(payload_dir / "config.ini", arcname="payload/config.ini")

            result = _run_materialization_phase(root, artifact_type="binary")

        registry = result["readable_material_registry"]
        self.assertTrue(any(item["status"] == "materialized" for item in registry))
        self.assertTrue(any("materialized" in str(item["derived_path"]) for item in registry if item["derived_path"]))
        self.assertEqual(result["materialization_coverage"]["uncovered_files"], 0)

    def test_build_observable_inventory_collects_ips_and_merges_domain_metadata(self) -> None:
        report = {
            "findings": {
                "domains": [
                    {
                        "kind": "domain",
                        "value": "api.demo.example",
                        "source": "secret_scan_text",
                        "confidence": "high",
                        "location": {"path": "/tmp/config.json", "line": 1},
                    }
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [
                    {
                        "kind": "ip",
                        "value": "10.1.1.4",
                        "source": "secret_scan_text",
                        "confidence": "medium",
                        "classification": "private",
                        "location": {"path": "/tmp/config.json", "line": 2},
                    }
                ],
                "candidate_secrets": [
                    {
                        "kind": "google_api_key",
                        "value": "AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw",
                        "source": "secret_scan_text",
                        "confidence": "high",
                        "location": {"path": "/tmp/strings.xml", "line": 3},
                    }
                ],
            },
            "cert_keystore_inventory": [
                {
                    "path": "/tmp/certs/ca.pem",
                    "kind": "certificate",
                    "classification": "public_ca",
                    "sensitivity": "public",
                }
            ],
        }

        inventory = _build_observable_inventory(report)

        self.assertEqual(inventory["observable_summary"]["ips_count"], 1)
        self.assertEqual(inventory["observable_summary"]["domains_count"], 1)
        self.assertTrue(any(item["classification"] == "private" for item in inventory["observable_inventory"]["ips"]))
        self.assertTrue(any(item["domain_kind"] == "subdomain" for item in inventory["observable_inventory"]["domains"]))
        self.assertTrue(any(item["kind"] == "certificate" for item in inventory["observable_inventory"]["secrets"]))

    def test_build_observable_inventory_reads_persisted_raw_jsonl(self) -> None:
        report = {
            "findings": {
                "domains": [
                    {
                        "kind": "domain",
                        "value": "api.demo.example",
                        "source": "secret_scan_text",
                        "confidence": "high",
                        "location": {"path": "/tmp/config.json", "line": 1},
                    }
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "candidate_secrets": [],
            },
            "cert_keystore_inventory": [],
            "artifacts": {},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            report["artifacts"].update(_persist_observable_raw_outputs(root, report))
            inventory = _build_observable_inventory(report)

        self.assertEqual(inventory["observable_summary"]["domains_count"], 1)
        self.assertEqual(
            report["artifacts"]["observable_raw_paths"]["domains"],
            str(root / "script-results" / "observables" / "raw" / "domains.jsonl"),
        )
        self.assertNotIn("subdomains", report["artifacts"]["observable_raw_paths"])

    def test_exhaustive_secret_scan_skips_observables_from_excluded_firmware_apks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            excluded_apk = root / "readable" / "rootfs" / "product" / "priv-app" / "AtvAxel" / "AtvAxel.apk"
            reviewable_apk = root / "readable" / "rootfs" / "system" / "priv-app" / "Entel" / "Entel.apk"
            excluded_apk.parent.mkdir(parents=True, exist_ok=True)
            reviewable_apk.parent.mkdir(parents=True, exist_ok=True)
            excluded_key = "AIzaSyAbhQTRyOraaYXplM0P2tu-yfyGSA_6dug"
            reviewable_key = "AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw"
            excluded_apk.write_bytes(f"{excluded_key}\nhttps://developers.google.com\n".encode("utf-8"))
            reviewable_apk.write_bytes(f"{reviewable_key}\nhttps://api.operator.example/v1\n".encode("utf-8"))
            report = {
                "apk_inventory": [
                    {
                        "path": str(excluded_apk),
                        "relative_path": "readable/rootfs/product/priv-app/AtvAxel/AtvAxel.apk",
                        "excluded_from_review": True,
                        "classification": "google_base",
                        "exclusion_reason": "APK base de infraestructura Google/GMS",
                    },
                    {
                        "path": str(reviewable_apk),
                        "relative_path": "readable/rootfs/system/priv-app/Entel/Entel.apk",
                        "excluded_from_review": False,
                        "classification": "custom_or_oem",
                    },
                ]
            }

            result = _run_exhaustive_secret_scan(root, artifact_type="firmware", report=report)

        secret_values = {item["value"] for item in result["findings"]["candidate_secrets"]}
        self.assertNotIn(excluded_key, secret_values)
        self.assertIn(reviewable_key, secret_values)
        excluded_entry = next(
            item
            for item in result["file_inventory"]
            if item["relative_path"] == "readable/rootfs/product/priv-app/AtvAxel/AtvAxel.apk"
        )
        self.assertEqual(excluded_entry["coverage_status"], "skipped")
        self.assertEqual(excluded_entry["observable_promotion_status"], "excluded_apk_policy")

    def test_sensitive_auth_material_references_are_secrets_not_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "SgcAnalyticsAgent.strings.txt"
            text = "\n".join(
                [
                    'api_key_file="/system/etc/certs/sana/entel-API-KEY.txt.enc"',
                    'client_keystore="/system/etc/certs/sana/entel-DIW252.p12.enc"',
                    'keystore_passphrase="entel-DIW252.passphrase.txt"',
                    'demo_api_key="demonstrator-API-KEY.txt"',
                    "mqtt_url=ssl://a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com:8883",
                ]
            )
            path.write_text(text + "\n", encoding="utf-8")

            findings = _extract_text_blob_findings(text, source="secret_scan_text", path=path)

        secrets_by_kind = {
            item["kind"]: item["value"]
            for item in findings["candidate_secrets"]
            if item["kind"]
            in {
                "encrypted_api_key",
                "encrypted_client_keystore",
                "keystore_passphrase",
                "plaintext_api_key_file",
            }
        }
        self.assertEqual(
            secrets_by_kind["encrypted_api_key"],
            "/system/etc/certs/sana/entel-API-KEY.txt.enc",
        )
        self.assertEqual(
            secrets_by_kind["encrypted_client_keystore"],
            "/system/etc/certs/sana/entel-DIW252.p12.enc",
        )
        self.assertEqual(secrets_by_kind["keystore_passphrase"], "entel-DIW252.passphrase.txt")
        self.assertEqual(secrets_by_kind["plaintext_api_key_file"], "demonstrator-API-KEY.txt")
        self.assertFalse(
            any("system/etc/certs/sana" in str(item.get("value") or "") for item in findings["endpoints"])
        )

    def test_generic_structured_config_correlates_endpoints_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "arrays.xml"
            text = """
            <resources>
              <array name="backend_config">
                <item>{"mqtt_broker_uri":"ssl://a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com:8883","check_in_url":"https://api.vendor.example/device/%1$s/check-in","certificate_and_private_key":"/system/etc/certs/vendor/client.p12.enc","api_key":"/system/etc/certs/vendor/API-KEY.txt.enc","cert_keystore_password":"TgC12HoIYZY58GKuiniTXBlusZaf9wN7","decrypt_key":"RESCUE_COMMON0","ca_root":"/system/etc/certs/vendor/AmazonRootCA1.pem"}</item>
              </array>
            </resources>
            """
            path.write_text(text, encoding="utf-8")

            findings = _extract_text_blob_findings(text, source="secret_scan_text", path=path)

        endpoints = {item["value"]: item for item in findings["endpoints"]}
        self.assertIn("ssl://a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com:8883", endpoints)
        self.assertIn("https://api.vendor.example/device/%1$s/check-in", endpoints)
        group_ids = {str(item.get("config_group_id") or "") for item in endpoints.values() if item.get("config_group_id")}
        self.assertEqual(len(group_ids), 1)
        self.assertTrue(all(item.get("operational_correlation") for item in endpoints.values()))

        secrets = {item["value"]: item for item in findings["candidate_secrets"]}
        self.assertIn("/system/etc/certs/vendor/client.p12.enc", secrets)
        self.assertIn("/system/etc/certs/vendor/API-KEY.txt.enc", secrets)
        self.assertIn("TgC12HoIYZY58GKuiniTXBlusZaf9wN7", secrets)
        self.assertIn("RESCUE_COMMON0", secrets)
        self.assertTrue(secrets["RESCUE_COMMON0"].get("operational_correlation"))

    def test_endpoint_noise_paths_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "noise.strings.txt"
            text = "\n".join(["/string", "Network/Map", "invoke-direct/range", "invoke-virtual/range"])
            path.write_text(text + "\n", encoding="utf-8")

            findings = _extract_text_blob_findings(text, source="secret_scan_text", path=path)

        endpoint_values = {item["value"] for item in findings["endpoints"]}
        self.assertFalse(endpoint_values & {"/string", "Network/Map", "invoke-direct/range", "invoke-virtual/range"})
        rejected_values = {item["value"] for item in findings["endpoint_rejected_candidates"]}
        self.assertIn("/string", rejected_values)
        self.assertIn("Network/Map", rejected_values)

    def test_split_structured_http_config_synthesizes_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "backend.properties"
            text = "\n".join(
                [
                    "scheme=https",
                    "host=api.vendor.com",
                    "port=443",
                    "path=/v1/device/check-in",
                    "api_key=ABCDEF1234567890",
                ]
            )
            path.write_text(text + "\n", encoding="utf-8")

            findings = _extract_text_blob_findings(text, source="secret_scan_text", path=path)

        endpoints = {item["value"]: item for item in findings["endpoints"]}
        self.assertIn("https://api.vendor.com:443/v1/device/check-in", endpoints)
        self.assertEqual(endpoints["https://api.vendor.com:443/v1/device/check-in"]["protocol_hint"], "http")
        self.assertTrue(endpoints["https://api.vendor.com:443/v1/device/check-in"].get("operational_correlation"))

    def test_cert_keystore_inventory_includes_encrypted_sana_auth_material(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            certs = root / "readable" / "rootfs" / "system" / "etc" / "certs" / "sana"
            certs.mkdir(parents=True, exist_ok=True)
            for name in (
                "entel-API-KEY.txt.enc",
                "entel-DIW252.p12.enc",
                "entel-DIW252.passphrase.txt",
                "demonstrator-API-KEY.txt",
            ):
                (certs / name).write_bytes(b"placeholder")

            inventory = _collect_cert_keystore_inventory([root])

        classification_by_name = {item["name"]: item["classification"] for item in inventory}
        self.assertEqual(classification_by_name["entel-API-KEY.txt.enc"], "encrypted_api_key")
        self.assertEqual(classification_by_name["entel-DIW252.p12.enc"], "encrypted_client_keystore")
        self.assertEqual(classification_by_name["entel-DIW252.passphrase.txt"], "keystore_passphrase")
        self.assertEqual(classification_by_name["demonstrator-API-KEY.txt"], "plaintext_api_key_file")


if __name__ == "__main__":
    unittest.main()
