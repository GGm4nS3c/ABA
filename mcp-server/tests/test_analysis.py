from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_mcp.analysis import build_analysis, persist_analysis_outputs


class AnalysisSynthesisTest(unittest.TestCase):
    def test_build_analysis_identifies_aloha_from_local_and_web_evidence(self) -> None:
        report = {
            "run_id": "apk-deep-aloha",
            "artifact": {
                "path": "/samples/aloha.apk",
                "type": "apk",
                "package": "com.esolutions.aloha.ionic.client",
                "app_name": "aloha-mobile",
                "project_name": "AlohaDemo",
            },
            "scan": {
                "status": "partial_success",
                "tools_used": ["apktool", "jadx", "apkleaks"],
                "errors": [],
            },
            "findings": {
                "domains": [
                    {
                        "kind": "domain",
                        "value": "aloha.cl.entel.turnosaloha.com",
                        "source": "regex_static",
                        "confidence": "high",
                        "location": {"path": "/tmp/app.js", "line": 1},
                    }
                ],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [
                    {
                        "kind": "api_endpoint",
                        "value": "https://aloha.cl.entel.turnosaloha.com/aloha",
                        "source": "regex_static",
                        "confidence": "high",
                        "location": {"path": "/tmp/app.js", "line": 1},
                    }
                ],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
        }
        refs = [
            {
                "title": "Aloha",
                "url": "https://aloha.movistar.turnosaloha.com/aloha/loginCentral.do",
                "snippet": "Portal de Aloha",
                "source_type": "official",
            }
        ]
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=refs):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["identity"]["artifact_class"], "android_application")
        self.assertEqual(analysis["identity"]["classification"], "identified")
        self.assertEqual(analysis["identity"]["confidence"], "high")
        self.assertTrue(
            any(item.get("value") == "turnosaloha.com" for item in analysis["identity"]["supporting_evidence"])
        )
        self.assertTrue(analysis["external_references"])

    def test_build_analysis_materializes_full_private_key_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            key_path = root / "private-key.pem"
            key_path.write_text(
                "\n".join(
                    [
                        "-----BEGIN RSA PRIVATE KEY-----",
                        "MIICXQIBAAKBgQDdemoSecretLine",
                        "-----END RSA PRIVATE KEY-----",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "run_id": "firmware-secret",
                "artifact": {
                    "path": "/samples/fw.bin",
                    "type": "firmware",
                    "app_name": "F6600P",
                    "project_name": "BeegolAudit",
                },
                "scan": {"status": "success", "tools_used": ["unblob"], "errors": []},
                "findings": {
                    "domains": [],
                    "ips": [],
                    "urls": [],
                    "repo_urls": [],
                    "api_endpoints": [],
                    "candidate_secrets": [
                        {
                            "kind": "pem_private_key",
                            "value": "rsa_private_key:sha256:deadbeef",
                            "source": "regex_static",
                            "confidence": "high",
                            "location": {"path": str(key_path), "line": 1},
                        }
                    ],
                    "decoded_hits": [],
                    "vulnerabilities": [],
                },
            }
            with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
                analysis = build_analysis(report, run_dir=root)
                markdown = persist_analysis_outputs(root, report)

            self.assertIn("BEGIN RSA PRIVATE KEY", analysis["secrets_report"]["items"][0]["value"])
            self.assertTrue(Path(markdown["analysis_json_path"]).exists())
            self.assertTrue(Path(markdown["analysis_md_path"]).exists())
            self.assertIn("BEGIN RSA PRIVATE KEY", Path(markdown["analysis_md_path"]).read_text(encoding="utf-8"))

    def test_build_analysis_identifies_router_firmware_from_model_and_web(self) -> None:
        report = {
            "run_id": "firmware-beegol",
            "artifact": {
                "path": "/samples/F6600P.bin.zip",
                "type": "firmware",
                "app_name": "F6600P_V9.0.10P6N37_FlashV2_UPGRADE_BOOTLDR.bin",
                "project_name": "BeegolAudit",
            },
            "scan": {"status": "partial_success", "tools_used": ["unblob"], "errors": []},
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [
                    {
                        "kind": "url",
                        "value": "http://%s:52869",
                        "source": "regex_static",
                        "confidence": "medium",
                        "location": {"path": "/tmp/etc/IGD.skl", "line": 7},
                    }
                ],
                "repo_urls": [],
                "api_endpoints": [
                    {
                        "kind": "api_endpoint",
                        "value": "http://%s:52869",
                        "source": "regex_static",
                        "confidence": "medium",
                        "location": {"path": "/tmp/etc/IGD.skl", "line": 7},
                    }
                ],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "family": {
                "family_detected": "router_ont_linux",
                "family_confidence": "high",
                "family_evidence": [{"type": "router_hint", "value": "tr064"}],
                "analysis_plan_executed": [{"phase": "analysis", "title": "Extraccion y triage Linux embebido", "status": "success"}],
            },
            "methodology_steps": [
                {
                    "phase": "classification",
                    "title": "Clasificacion inicial por familia",
                    "status": "success",
                    "reason": "Se detecto router_ont_linux a partir de servicios TR-064.",
                    "artifacts": ["/tmp/etc/IGD.skl"],
                }
            ],
            "partition_inventory": [],
            "filesystem_inventory": [],
            "boot_artifacts": [],
            "apk_inventory": [],
            "apex_inventory": [],
            "cert_keystore_inventory": [],
            "sbom": {"syft": None, "grype": None},
            "active_validations": [],
        }
        refs = [
            {
                "title": "Zxhn F6600p - Zte",
                "url": "https://www.zte.com.cn/global/product_index/smart_home_en/ont/zxhn-f6600p/zxhn-f6600p.html",
                "snippet": "The ZXHN F6600P is an AX3000 dual-band triple-play GPON gateway.",
                "source_type": "official",
            }
        ]
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=refs):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["identity"]["vendor"], "ZTE")
        self.assertEqual(analysis["identity"]["classification"], "identified")
        self.assertEqual(analysis["identity"]["confidence"], "high")
        self.assertIn("router", analysis["identity"]["purpose"])
        self.assertEqual(analysis["family"]["family_detected"], "router_ont_linux")
        markdown = persist_analysis_outputs(Path("/tmp"), dict(report))
        self.assertTrue(Path(markdown["analysis_md_path"]).exists())
        self.assertIn("Familia de Firmware", Path(markdown["analysis_md_path"]).read_text(encoding="utf-8"))

    def test_build_analysis_derives_secret_report_and_owasp_for_apk_vulnerabilities(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            strings_path = root / "apktool" / "res" / "values" / "strings.xml"
            strings_path.parent.mkdir(parents=True, exist_ok=True)
            strings_path.write_text(
                '<resources>\n<string name="test_url">https://adm1n:passw0rd@dev.victim.com</string>\n</resources>\n',
                encoding="utf-8",
            )
            crypto_path = root / "jadx" / "sources" / "com" / "example" / "WeakCrypto.java"
            crypto_path.parent.mkdir(parents=True, exist_ok=True)
            crypto_path.write_text(
                "\n".join(
                    [
                        "package com.example;",
                        "import javax.crypto.spec.SecretKeySpec;",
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

            report = {
                "run_id": "apk-ovaa",
                "artifact": {
                    "path": "/samples/app-debug.apk",
                    "type": "apk",
                    "package": "oversecured.ovaa",
                    "project_name": "OVAA",
                    "artifact_name": "app-debug",
                },
                "scan": {"status": "partial_success", "tools_used": ["apktool", "jadx"], "errors": []},
                "findings": {
                    "domains": [],
                    "urls": [],
                    "ips": [],
                    "repo_urls": [],
                    "api_endpoints": [],
                    "candidate_secrets": [],
                    "decoded_hits": [],
                    "vulnerabilities": [
                        {
                            "rule_id": "android.hardcoded_password_or_token",
                            "title": "Hardcoded password, token or embedded credential",
                            "severity": "high",
                            "confidence": "medium",
                            "evidence": [
                                {"path": str(strings_path), "line": 2, "surface": "res_xml"},
                            ],
                        },
                        {
                            "rule_id": "android.hardcoded_crypto_key",
                            "title": "Hardcoded cryptographic material",
                            "severity": "high",
                            "confidence": "high",
                            "evidence": [
                                {"path": str(crypto_path), "line": 5, "surface": "java_text"},
                            ],
                        },
                    ],
                },
            }

            with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
                analysis = build_analysis(report, run_dir=root)

            self.assertEqual(analysis["secrets_report"]["count"], 2)
            values = [item["value"] for item in analysis["secrets_report"]["items"]]
            self.assertIn("https://adm1n:passw0rd@dev.victim.com", values)
            self.assertIn("49u5gh249gh24985ghf429gh4ch8f23f", values)
            owasp_ids = {item["id"] for item in analysis["owasp_mobile_top_10_2024"]["categories"]}
            self.assertIn("M1", owasp_ids)
            self.assertIn("M10", owasp_ids)
            self.assertTrue(any(item["kind"] == "secret" for item in analysis["findings_report"]))

    def test_build_analysis_uses_user_context_as_soft_identity_signal(self) -> None:
        report = {
            "run_id": "firmware-entel",
            "artifact": {
                "path": "/samples/entel_diw252v.zip",
                "type": "firmware",
                "app_name": "entel_diw252v",
                "project_name": "enteltv",
                "analysis_context": "Firmware de STB DIW252 con Amlogic S905X5M, Entel, Android 14",
            },
            "scan": {"status": "success", "tools_used": ["payload-dumper-go"], "errors": []},
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "family": {
                "family_detected": "android_ota_ab",
                "family_confidence": "high",
                "family_evidence": [{"type": "ota_metadata", "value": "post-sdk-level=34"}],
            },
        }
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["overview"]["analysis_context"], report["artifact"]["analysis_context"])
        self.assertEqual(analysis["identity"]["vendor"], "Entel")
        self.assertEqual(analysis["identity"]["model"], "DIW252")
        self.assertIn("STB/Android TV", analysis["identity"]["purpose"])
        self.assertTrue(
            any(item.get("type") == "user_context" for item in analysis["identity"]["supporting_evidence"])
        )

    def test_build_analysis_reports_context_conflict(self) -> None:
        report = {
            "run_id": "apk-mismatch",
            "artifact": {
                "path": "/samples/app.apk",
                "type": "apk",
                "package": "com.example.app",
                "project_name": "Mismatch",
                "analysis_context": "Firmware de router ONT con Linux embebido",
            },
            "scan": {"status": "success", "tools_used": ["apktool"], "errors": []},
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
        }
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertTrue(
            any("tipo de artefacto distinto" in item for item in analysis["limitations"])
        )
        self.assertIn("se privilegió la evidencia técnica", analysis["identity"]["rationale"])

    def test_build_analysis_humanizes_jadx_progress_limitations(self) -> None:
        report = {
            "run_id": "jadx-progress",
            "artifact": {
                "path": "/samples/app.apk",
                "type": "apk",
                "artifact_name": "app",
                "project_name": "Demo",
            },
            "scan": {
                "status": "partial_success",
                "tools_used": ["apktool", "jadx"],
                "errors": [
                    "jadx: INFO  - loading ...\n"
                    "INFO  - processing ...\n"
                    "INFO  - progress: 2319 of 12161 (19%)\n"
                ],
            },
            "findings": {
                "domains": [],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
        }

        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        limitations_text = "\n".join(analysis["limitations"])
        self.assertIn("jadx: la decompilación no terminó limpiamente", limitations_text)
        self.assertNotIn("progress:", limitations_text)

    def test_build_analysis_filters_firmware_hallazgos_to_actionable_signal(self) -> None:
        report = {
            "run_id": "firmware-actionable",
            "artifact": {
                "path": "/samples/entel.zip",
                "type": "firmware",
                "app_name": "entel_diw252v",
                "project_name": "enteltv",
            },
            "scan": {"status": "success", "tools_used": ["payload-dumper-go"], "errors": []},
            "findings": {
                "domains": [
                    {
                        "kind": "domain",
                        "value": "android.googlesource.com",
                        "source": "regex_static",
                        "location": {"path": "/tmp/build.prop", "line": 8},
                    }
                ],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "api_endpoints": [
                    {
                        "kind": "api_endpoint",
                        "value": "mqtts://broker.entel.example:8883",
                        "source": "regex_static",
                        "location": {"path": "/tmp/etc/agent.conf", "line": 12, "surface": "text"},
                    },
                    {
                        "kind": "api_endpoint",
                        "value": "https://streams.videolan.org/upload/",
                        "source": "regex_static",
                        "location": {"path": "/tmp/strings.txt", "line": 90, "surface": "text"},
                    },
                ],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "cert_keystore_inventory": [
                {
                    "path": "/tmp/etc/sota.prod.privkey.p12",
                    "name": "sota.prod.privkey.p12",
                    "kind": "keystore",
                    "size": 1024,
                },
                {
                    "path": "/tmp/etc/fsverity-release.der",
                    "name": "fsverity-release.der",
                    "kind": "certificate",
                    "size": 256,
                },
            ],
            "pkcs12_details": [
                {
                    "path": "/tmp/etc/sota.prod.privkey.p12",
                    "status": "blocked_by_missing_material",
                    "note": "No se pudo abrir el PKCS#12 sin passphrase valida.",
                }
            ],
            "active_validations": [
                {
                    "protocol": "mqtt_tls",
                    "target": "broker.entel.example:8883",
                    "status": "validated",
                    "artifact": "/tmp/active-validations/mqtt-tls-00.txt",
                    "reason": "Se verifico handshake TLS hacia un broker/candidato MQTT detectado estaticamente.",
                },
                {
                    "protocol": "mqtt_subscribe",
                    "target": "broker.entel.example:8883",
                    "status": "blocked_by_missing_material",
                    "artifact": None,
                    "reason": "Se detecto broker MQTT, pero falta material cliente utilizable para una PoC razonable.",
                },
                {
                    "protocol": "https",
                    "target": "streams.videolan.org:443",
                    "status": "not_attempted",
                    "artifact": None,
                    "reason": "No relevante",
                },
            ],
        }

        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        findings = analysis["findings_report"]
        titles = {item["title"] for item in findings}
        categories = {item["category"] for item in findings}
        self.assertIn("Broker MQTT o endpoint TLS configurado", titles)
        self.assertIn("Keystore o material sensible embebido", titles)
        self.assertIn("Validación activa mqtt_tls", titles)
        self.assertIn("mqtt_broker", categories)
        self.assertIn("mtls_material", categories)
        self.assertNotIn("android.googlesource.com", json.dumps(findings))
        self.assertNotIn("streams.videolan.org", json.dumps(findings))

    def test_build_analysis_skips_duplicate_secret_backed_vulnerability_in_hallazgos(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            strings_path = root / "apktool" / "res" / "values" / "strings.xml"
            strings_path.parent.mkdir(parents=True, exist_ok=True)
            strings_path.write_text(
                '<resources>\n<string name="test_url">https://adm1n:passw0rd@dev.victim.com</string>\n</resources>\n',
                encoding="utf-8",
            )

            report = {
                "run_id": "apk-dedupe",
                "artifact": {
                    "path": "/samples/app-debug.apk",
                    "type": "apk",
                    "package": "oversecured.ovaa",
                    "project_name": "OVAA",
                },
                "scan": {"status": "success", "tools_used": ["apktool"], "errors": []},
                "findings": {
                    "domains": [],
                    "urls": [],
                    "ips": [],
                    "repo_urls": [],
                    "api_endpoints": [],
                    "candidate_secrets": [],
                    "decoded_hits": [],
                    "vulnerabilities": [
                        {
                            "rule_id": "android.hardcoded_password_or_token",
                            "title": "Hardcoded password, token or embedded credential",
                            "severity": "high",
                            "confidence": "medium",
                            "evidence": [
                                {"path": str(strings_path), "line": 2, "surface": "res_xml"},
                            ],
                        }
                    ],
                },
            }

            with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
                analysis = build_analysis(report, run_dir=root)

            findings = analysis["findings_report"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["kind"], "secret")

    def test_build_analysis_treats_public_ca_as_trust_material_not_secret(self) -> None:
        report = {
            "run_id": "firmware-public-ca",
            "artifact": {
                "path": "/samples/beegol-agent.tar.gz",
                "type": "firmware",
                "artifact_name": "beegol-agent",
                "project_name": "Beegol",
            },
            "scan": {"status": "success", "tools_used": ["readelf", "strings"], "errors": []},
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "family": {
                "family_detected": "packaged_agent",
                "family_confidence": "medium",
                "family_evidence": [{"type": "packaged_agent_layout", "value": "container=tar;elfs=4;libs=0"}],
            },
            "cert_keystore_inventory": [
                {
                    "path": "/tmp/beegol-agent/ca.pem",
                    "name": "ca.pem",
                    "kind": "certificate",
                    "size": 2792,
                }
            ],
        }

        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["secrets_report"]["count"], 0)
        self.assertFalse(any(item["kind"] == "sensitive_artifact" for item in analysis["findings_report"]))
        self.assertEqual(analysis["agent_summary_card"]["evidence_summary"]["public_trust_anchor_count"], 1)
        self.assertEqual(analysis["agent_summary_card"]["evidence_summary"]["sensitive_cert_keystore_count"], 0)
        self.assertIn("certificado público de confianza", analysis["agent_summary_card"]["narrative"])

    def test_build_analysis_generates_firmware_agent_summary_card(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            build_prop = root / "readable" / "rootfs" / "system" / "build.prop"
            build_prop.parent.mkdir(parents=True, exist_ok=True)
            build_prop.write_text(
                "\n".join(
                    [
                        "ro.secure=1",
                        "ro.adb.secure=1",
                        "ro.debuggable=0",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            vendor_prop = root / "script-results" / "tool-outputs" / "android-ota" / "boot" / "vendor_boot" / "vendor_ramdisk01_root" / "prop.default"
            vendor_prop.parent.mkdir(parents=True, exist_ok=True)
            vendor_prop.write_text("security.perf_harden=1\n", encoding="utf-8")
            report = {
                "run_id": "firmware-entel-card",
                "artifact": {
                    "path": "/samples/entel_diw252v.zip",
                    "type": "firmware",
                    "artifact_name": "entel_diw252v",
                    "project_name": "enteltv",
                    "analysis_context": "firmware de stb diw252 con Amlogic S905X5M entel con android 14",
                },
                "scan": {"status": "success", "tools_used": ["payload-dumper-go", "avbtool"], "errors": []},
                "findings": {
                    "domains": [],
                    "ips": [],
                    "urls": [],
                    "repo_urls": [],
                    "api_endpoints": [],
                    "candidate_secrets": [],
                    "decoded_hits": [],
                    "vulnerabilities": [],
                },
                "family": {
                    "family_detected": "android_ota_ab",
                    "family_confidence": "high",
                    "family_evidence": [{"type": "ota_metadata", "value": "post-sdk-level=34"}],
                },
                "raw_results": {
                    "ota_metadata": {
                        "post-build": "ENTEL/entel_diw252v/m252_entel:14/UKG3.240822.001/14.0.0.14:user/release-keys",
                        "post-sdk-level": "34",
                        "post-security-patch-level": "2025-08-01",
                        "pre-device": "m252_entel",
                    }
                },
                "partition_inventory": [{"name": "system", "path": str(root / "script-results" / "tool-outputs" / "system.img")}],
                "filesystem_inventory": [{"partition": "system", "filesystem_type": "erofs", "status": "success"}],
                "boot_artifacts": [{"image": str(root / "script-results" / "tool-outputs" / "boot.img"), "status": "success", "output_dir": str(root / "script-results" / "tool-outputs" / "boot")}],
                "apk_inventory": [{"path": str(root / "readable" / "rootfs" / "system" / "priv-app" / "Entel_Launcher.apk"), "reviewable": True, "excluded_from_review": False}],
                "cert_keystore_inventory": [{"path": str(root / "readable" / "rootfs" / "system" / "etc" / "certs" / "sota.prod.privkey.p12"), "kind": "keystore"}],
                "active_validations": [{"protocol": "mqtt_tls", "status": "validated", "target": "broker.entel.example:8883", "reason": "Handshake TLS verificado."}],
                "avb_artifacts": [{"image": str(root / "script-results" / "tool-outputs" / "vbmeta.img")}],
            }
            with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
                analysis = build_analysis(report, run_dir=root)

            card = analysis["agent_summary_card"]
            self.assertEqual(card["artifact_scope"], "firmware_with_embedded_app_inventory")
            self.assertIn("Android 14", card["narrative"])
            self.assertIn("AVB", card["narrative"])
            self.assertIn("ro.secure=1", card["narrative"])
            self.assertIn("artefacto autenticador sensible", card["narrative"])
            self.assertIn("no se ejecutó revisión profunda de APK", card["narrative"])
            self.assertNotIn("network_security_config", card["narrative"])

    def test_build_analysis_exposes_secret_scan_coverage_and_blocked_items(self) -> None:
        report = {
            "run_id": "apk-secret-coverage",
            "artifact": {
                "path": "/samples/app-debug.apk",
                "type": "apk",
                "artifact_name": "app-debug",
                "package": "com.example.demo",
                "project_name": "Demo",
            },
            "scan": {"status": "success", "tools_used": ["apktool", "jadx"], "errors": []},
            "findings": {
                "domains": [],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [
                    {
                        "kind": "google_api_key",
                        "value": "AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw",
                        "source": "secret_scan_text",
                        "layers": ["text_tree"],
                        "location": {"path": "/tmp/apktool/res/values/strings.xml", "line": 2},
                    }
                ],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "secret_scan_layers_run": ["text_tree", "binary_strings", "specialized_parser", "fallback"],
            "secret_scan_coverage": {
                "total_files": 7,
                "analyzed_files": 7,
                "blocked_files": 1,
                "error_files": 0,
                "uncovered_files": 0,
                "by_layer": {"text_tree": 4, "binary_strings": 2, "specialized_parser": 2, "fallback": 1},
                "by_kind": {"text": 4, "binary": 2, "keystore": 1},
            },
            "secret_scan_summary": {
                "candidate_secrets_count": 1,
                "files_with_candidate_secrets": 1,
                "blocked_items_count": 1,
                "high_value_secret_files_count": 1,
            },
            "blocked_items": [
                {
                    "path": "/tmp/client.p12",
                    "relative_path": "client.p12",
                    "layer": "specialized_parser",
                    "reason": "pkcs12_password_required",
                }
            ],
            "high_value_secret_files": [
                {
                    "path": "/tmp/apktool/res/values/strings.xml",
                    "relative_path": "apktool/res/values/strings.xml",
                    "mime_or_kind": "text",
                    "classification": "unknown",
                    "sensitivity": "unknown",
                    "layers": ["text_tree"],
                    "candidate_secrets_count": 1,
                }
            ],
        }

        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["secret_scan_coverage"]["uncovered_files"], 0)
        self.assertEqual(analysis["secret_scan_summary"]["candidate_secrets_count"], 1)
        self.assertEqual(len(analysis["blocked_items"]), 1)
        self.assertEqual(len(analysis["high_value_secret_files"]), 1)
        self.assertIn("Búsqueda exhaustiva de secretos", analysis["agent_summary_card"]["coverage"]["analyzed"][1])
        self.assertIn("bloqueados", " ".join(analysis["agent_summary_card"]["coverage"]["not_analyzed"]))

    def test_build_analysis_generates_apk_agent_summary_card(self) -> None:
        report = {
            "run_id": "apk-summary-card",
            "artifact": {
                "path": "/samples/app-debug.apk",
                "type": "apk",
                "artifact_name": "app-debug",
                "package": "oversecured.ovaa",
                "project_name": "OVAA",
            },
            "scan": {"status": "success", "tools_used": ["apktool", "jadx"], "errors": []},
            "findings": {
                "domains": [],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
        }
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        card = analysis["agent_summary_card"]
        self.assertEqual(card["artifact_scope"], "apk_deep_analysis")
        self.assertIn("APK", card["narrative"])

    def test_build_analysis_generates_elf_agent_summary_card(self) -> None:
        report = {
            "run_id": "elf-summary-card",
            "artifact": {
                "path": "/samples/agent.bin",
                "type": "elf",
                "artifact_name": "agent",
                "project_name": "AgentProject",
            },
            "scan": {"status": "success", "tools_used": ["readelf", "strings"], "errors": []},
            "findings": {
                "domains": [],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
        }
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        card = analysis["agent_summary_card"]
        self.assertEqual(card["artifact_scope"], "elf_binary_analysis")
        self.assertIn("ELF", card["narrative"])

    def test_build_analysis_exposes_windows_package_identity_and_scope(self) -> None:
        report = {
            "run_id": "msix-summary-card",
            "artifact": {
                "path": "/samples/demo.msix",
                "type": "msix",
                "artifact_name": "demo",
                "app_name": "Demo Desktop",
                "package": "Vendor.Demo",
                "project_name": "WindowsProject",
            },
            "scan": {"status": "success", "tools_used": ["unzip", "rabin2", "capa"], "errors": []},
            "findings": {
                "domains": [],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "windows_package_analysis": {
                "format": "msix",
                "status": "success",
                "manifests": [
                    {
                        "identity": {"Name": "Vendor.Demo", "Publisher": "CN=Vendor", "Version": "1.2.3.4"},
                        "properties": {"DisplayName": "Demo Desktop", "PublisherDisplayName": "Vendor"},
                        "capabilities": [
                            {"name": "internetClient", "restricted": False},
                            {"name": "runFullTrust", "restricted": True},
                        ],
                        "applications": [{"Id": "App", "Executable": "Demo.exe"}],
                        "full_trust_requested": True,
                    }
                ],
                "pe_inventory": [{"member_name": "Demo.exe", "metadata_analyzed": True, "deep_analyzed": True}],
                "signatures": [],
                "summary": {
                    "manifest_count": 1,
                    "capabilities_count": 2,
                    "applications_count": 1,
                    "pe_count": 1,
                    "pe_metadata_analyzed_count": 1,
                    "pe_deep_analyzed_count": 1,
                    "signature_present": False,
                    "full_trust_requested": True,
                },
            },
        }
        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["identity"]["artifact_class"], "windows_application_package")
        self.assertEqual(analysis["identity"]["vendor"], "Vendor")
        self.assertEqual(analysis["agent_summary_card"]["artifact_scope"], "windows_package_static_analysis")
        self.assertEqual(analysis["windows_package_analysis"]["summary"]["pe_count"], 1)

    def test_build_analysis_exposes_materialization_observables_and_intelligence(self) -> None:
        report = {
            "run_id": "intelligence-visible",
            "artifact": {
                "path": "/samples/fw.zip",
                "type": "firmware",
                "artifact_name": "fw-demo",
                "project_name": "Demo",
            },
            "scan": {"status": "success", "tools_used": ["unblob", "strings"], "errors": []},
            "findings": {
                "domains": [],
                "urls": [],
                "ips": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
            "readable_material_registry": [
                {
                    "source_path": "/tmp/rootfs/system/build.prop",
                    "derived_path": "/tmp/rootfs/system/build.prop",
                    "material_type": "text",
                    "parser_tool": "firmware_materialization",
                    "depth": 0,
                    "status": "materialized",
                }
            ],
            "materialization_coverage": {
                "total_files": 1,
                "materialized_files": 1,
                "blocked_files": 0,
                "error_files": 0,
                "uncovered_files": 0,
            },
            "observable_inventory": {
                "domains": [
                    {
                        "kind": "domain",
                        "normalized_value": "api.demo.example",
                        "raw_value": "api.demo.example",
                        "source_path": "/tmp/rootfs/system/etc/config.json",
                    }
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "secrets": [],
            },
            "observable_summary": {
                "total_observables": 1,
                "domains_count": 1,
                "urls_count": 0,
                "api_endpoints_count": 0,
                "ips_count": 0,
                "secrets_count": 0,
            },
            "observable_cleaning_summary": {
                "enabled": True,
                "buckets": {
                    "domains": {
                        "raw_count": 3,
                        "cleaned_count": 1,
                        "filtered_count": 2,
                    }
                },
            },
            "intelligence_reviews": {
                "domains": {
                    "bucket": "domains",
                    "reviewed_count": 1,
                    "selected_count": 1,
                    "discarded_count": 0,
                    "summary": "Se detectó una superficie de red con señal útil.",
                    "selected": [
                        {
                            "kind": "domain",
                            "value": "api.demo.example",
                            "normalized_value": "api.demo.example",
                            "verdict": "likely_real",
                            "reasoning_summary": "Dominio first-party con forma operativa.",
                            "primary_location": {"path": "/tmp/rootfs/system/etc/config.json", "line": 1, "surface": "text_tree"},
                            "additional_locations_count": 0,
                            "tool_detectors": ["secret_scan_text"],
                            "occurrence_count": 1,
                        }
                    ],
                    "discarded": [],
                    "limitations": [],
                }
            },
            "intelligence_summary": {
                "summary_text": "Se priorizó una superficie de red probable y no se detectó ruido dominante.",
                "bucket_reviews": [{"bucket": "domains", "reviewed_count": 1, "selected_count": 1, "discarded_count": 0, "summary": "Se detectó una superficie de red con señal útil."}],
                "top_validated": [
                    {
                        "bucket": "domains",
                        "kind": "domain",
                        "value": "api.demo.example",
                        "verdict": "likely_real",
                        "reasoning_summary": "Dominio first-party con forma operativa.",
                    }
                ],
                "top_noise": [],
                "limitations": [],
            },
        }

        with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
            analysis = build_analysis(report, run_dir=Path("/tmp"))

        self.assertEqual(analysis["materialization_coverage"]["materialized_files"], 1)
        self.assertEqual(analysis["observable_summary"]["domains_count"], 1)
        self.assertEqual(analysis["observable_cleaning_summary"]["buckets"]["domains"]["cleaned_count"], 1)
        self.assertIn("domains", analysis["intelligence_reviews"])
        self.assertIn("superficie de red probable", analysis["agent_summary_card"]["narrative"])

    def test_persist_analysis_outputs_renders_intelligence_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            report = {
                "run_id": "intelligence-markdown",
                "artifact": {
                    "path": "/samples/app.apk",
                    "type": "apk",
                    "artifact_name": "app",
                    "project_name": "Demo",
                },
                "scan": {"status": "success", "tools_used": ["apktool"], "errors": []},
                "findings": {
                    "domains": [],
                    "urls": [],
                    "ips": [],
                    "repo_urls": [],
                    "api_endpoints": [],
                    "candidate_secrets": [],
                    "decoded_hits": [],
                    "vulnerabilities": [],
                },
                "materialization_coverage": {"total_files": 2, "materialized_files": 2, "blocked_files": 0, "error_files": 0, "uncovered_files": 0},
                "observable_summary": {"total_observables": 3, "domains_count": 1, "urls_count": 1, "api_endpoints_count": 0, "ips_count": 0, "secrets_count": 1},
                "intelligence_reviews": {"secrets": {"bucket": "secrets", "reviewed_count": 1, "selected_count": 1, "discarded_count": 0, "summary": "Se identificó una API key con contexto real.", "selected": [], "discarded": [], "limitations": []}},
                "intelligence_summary": {
                    "summary_text": "Se identificó señal útil en secretos y red.",
                    "bucket_reviews": [{"bucket": "secrets", "reviewed_count": 1, "selected_count": 1, "discarded_count": 0, "summary": "Se identificó una API key con contexto real."}],
                    "top_validated": [{"bucket": "secrets", "kind": "api_key", "value": "AIza...", "verdict": "likely_real", "reasoning_summary": "Aparece en configuración de aplicación."}],
                    "top_noise": [],
                    "limitations": [],
                },
            }
            with patch("scanner_mcp.analysis._search_duckduckgo", return_value=[]):
                paths = persist_analysis_outputs(root, report)
            markdown = Path(paths["analysis_md_path"]).read_text(encoding="utf-8")
        self.assertIn("Inteligencia Extraída", markdown)
        self.assertIn("Observables priorizados", markdown)


if __name__ == "__main__":
    unittest.main()
