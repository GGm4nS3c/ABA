from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scanner_mcp.server as server


class ServerElfTest(unittest.TestCase):
    def test_extract_text_blob_findings_supports_ips_and_mqtt_urls(self) -> None:
        findings = server._extract_text_blob_findings(
            "\n".join(
                [
                    "https://homolog.beegol.com/downloads",
                    "mqtts://broker.example.com:8883/device",
                    "127.0.0.1",
                    "Authorization: Bearer token-value-1234567890",
                ]
            ),
            source="strings_static",
            path=Path("/tmp/strings.txt"),
            include_ips=True,
        )

        self.assertEqual(
            {item["value"] for item in findings["domains"]},
            {"homolog.beegol.com", "broker.example.com"},
        )
        self.assertIn("127.0.0.1", {item["value"] for item in findings["ips"]})
        self.assertIn(
            "mqtts://broker.example.com:8883/device",
            {item["value"] for item in findings["endpoints"]},
        )
        self.assertTrue(findings["candidate_secrets"])

    def test_elf_static_analysis_returns_normalized_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sample = root / "agent.bin"
            sample.write_bytes(b"\x7fELFdemo")
            run_dir = root / "run"
            run_dir.mkdir()
            persisted_dir = root / "artifacts" / "agent"
            persisted_dir.mkdir(parents=True)
            file_report = run_dir / "file.txt"
            file_report.write_text(f"{sample}: ELF 32-bit LSB shared object, ARM", encoding="utf-8")
            analyze_result = {
                "sample_path": str(sample),
                "ok": True,
                "metadata": {
                    "arch": "arm",
                    "bits": "32",
                    "os": "linux",
                    "intrp": "/lib/ld-uClibc.so.0",
                    "stripped": "true",
                    "static": "false",
                    "havecode": "true",
                },
                "legibility": {
                    "level": "medium",
                    "summary": "The ELF is stripped, but it still exposes enough strings and imported behavior for IOC extraction and guided decompilation.",
                },
                "errors": [],
                "artifacts": {
                    "file": str(file_report),
                    "readelf_header": str(run_dir / "readelf-header.txt"),
                    "readelf_dynamic": str(run_dir / "readelf-dynamic.txt"),
                    "readelf_symbols": str(run_dir / "readelf-symbols.txt"),
                    "objdump_symbols": str(run_dir / "objdump-symbols.txt"),
                    "rabin2_info": str(run_dir / "rabin2-info.txt"),
                    "rabin2_strings": str(run_dir / "rabin2-strings.txt"),
                    "strings": str(run_dir / "strings.txt"),
                },
                "raw_results": {"file": {"ok": True}},
                "findings": {
                    "domains": [
                        {
                            "kind": "domain",
                            "value": "homolog.beegol.com",
                            "source": "strings_static",
                            "confidence": "medium",
                        }
                    ],
                    "ips": [
                        {
                            "kind": "ip",
                            "value": "127.0.0.1",
                            "source": "strings_static",
                            "confidence": "medium",
                        }
                    ],
                    "urls": [
                        {
                            "kind": "url",
                            "value": "https://homolog.beegol.com/downloads",
                            "source": "strings_static",
                            "confidence": "medium",
                        },
                        {
                            "kind": "url",
                            "value": "mqtts://broker.example.com:8883/device",
                            "source": "strings_static",
                            "confidence": "medium",
                        },
                    ],
                    "repo_urls": [],
                    "endpoints": [
                        {
                            "kind": "endpoint",
                            "value": "https://homolog.beegol.com/downloads",
                            "source": "strings_static",
                            "confidence": "medium",
                            "protocol_hint": "http",
                            "endpoint_shape": "absolute_url",
                        },
                        {
                            "kind": "endpoint",
                            "value": "mqtts://broker.example.com:8883/device",
                            "source": "strings_static",
                            "confidence": "medium",
                            "protocol_hint": "mqtt",
                            "endpoint_shape": "absolute_url",
                        },
                    ],
                    "api_endpoints": [
                        {
                            "kind": "api_endpoint",
                            "value": "https://homolog.beegol.com/downloads",
                            "source": "strings_static",
                            "confidence": "medium",
                        },
                        {
                            "kind": "api_endpoint",
                            "value": "mqtts://broker.example.com:8883/device",
                            "source": "strings_static",
                            "confidence": "medium",
                        },
                    ],
                    "candidate_secrets": [],
                    "decoded_hits": [],
                },
                "summary": {
                    "domains_count": 1,
                    "ips_count": 1,
                    "urls_count": 2,
                    "repo_urls_count": 0,
                    "endpoints_count": 2,
                    "api_endpoints_count": 2,
                    "candidate_secrets_count": 0,
                    "decoded_hits_count": 0,
                },
            }

            with (
                patch.object(server, "_make_run_dir", return_value=run_dir),
                patch.object(server, "_analyze_embedded_elf", return_value=analyze_result),
                patch.object(server, "_sha256", return_value="deadbeef"),
                patch.object(server, "_load_runtime_scanner_config", return_value={"results_root": str(root / "results"), "project_prefix": "Project_", "result_type_dirs": {"elf": "ELF_Results"}, "supported_extensions": {"elf_static_analysis": [".bin"]}}),
                patch.object(
                    server,
                    "_generate_analysis_outputs",
                    return_value={
                        "analysis_json_path": str(run_dir / "analysis.json"),
                        "analysis_md_path": str(run_dir / "analysis.md"),
                    },
                ),
                patch.object(
                    server,
                    "_persist_run_artifacts",
                    return_value={
                        "persisted_dir": str(persisted_dir),
                        "persisted_report_path": str(persisted_dir / "report.json"),
                    },
                ),
            ):
                report = server.elf_static_analysis(str(sample), "Beegol Lab")

            self.assertEqual(report["artifact"]["type"], "elf")
            self.assertEqual(report["artifact"]["architecture"], "arm")
            self.assertEqual(report["artifact"]["interpreter"], "/lib/ld-uClibc.so.0")
            self.assertIn("strings", report["artifacts"])
            self.assertEqual(report["summary"]["ips_count"], 1)
            self.assertGreaterEqual(report["summary"]["urls_count"], 2)
            self.assertGreaterEqual(report["summary"]["endpoints_count"], 2)
            self.assertEqual(report["scan"]["status"], "success")
            self.assertTrue(any("static extraction" in note.lower() for note in report["scan"]["notes"]))
            self.assertTrue(any("ARM32" in note for note in report["scan"]["notes"]))
            self.assertTrue(
                str(server.STATIC_BINARY_ANALYSIS_PLAYBOOK)
                == report["raw_results"]["playbook_path"]
            )
            self.assertEqual(report["artifact"]["project_name"], "Beegol Lab")
            self.assertTrue((run_dir / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
