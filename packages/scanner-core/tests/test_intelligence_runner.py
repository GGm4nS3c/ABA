from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_core.intelligence_runner import (
    _persist_observable_cleaned_inputs,
    build_intelligence_category_payload,
    run_intelligence_pipeline,
)


class IntelligenceRunnerTest(unittest.TestCase):
    def test_cleaning_preserves_operationally_correlated_public_cloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path = Path(tmpdir) / "domains.jsonl"
            raw_path.write_text(
                json.dumps(
                    {
                        "kind": "domain",
                        "normalized_value": "storage.googleapis.com",
                        "raw_value": "storage.googleapis.com",
                        "source_path": "/tmp/app.conf",
                        "location": {"path": "/tmp/app.conf", "line": 1},
                        "evidence_snippet": "api_key=secret bucket=storage.googleapis.com",
                        "operational_correlation": True,
                        "config_group_id": "group1",
                        "auth_material_refs": ["api_key"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/app.apk", "type": "apk"},
                "artifacts": {"observable_raw_paths": {"domains": str(raw_path)}},
            }

            summary = _persist_observable_cleaned_inputs(
                report,
                {
                    "intelligence": {
                        "observable_cleaning": {
                            "enabled": True,
                            "ignore_exact_domains": ["storage.googleapis.com"],
                        }
                    }
                },
            )

            cleaned_path = Path(report["artifacts"]["observable_cleaned_paths"]["domains"])
            cleaned = [json.loads(line) for line in cleaned_path.read_text(encoding="utf-8").splitlines() if line.strip()]

        self.assertEqual(summary["buckets"]["domains"]["cleaned_count"], 1)
        self.assertEqual(cleaned[0]["normalized_value"], "storage.googleapis.com")

    def test_cleaning_filters_msi_installer_noise_but_preserves_operational_invo_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_domains = tmp / "domains.jsonl"
            raw_urls = tmp / "urls.jsonl"
            raw_endpoints = tmp / "endpoints.jsonl"
            wix_source = "/results/readable/materialized/Binary.WixUIWixca"
            app_source = "/results/readable/materialized/app.cab/Path"
            raw_domains.write_text(
                "\n".join(
                    [
                        json.dumps({"kind": "domain", "normalized_value": "cacerts.digicert.com", "raw_value": "cacerts.digicert.com", "source_path": wix_source, "location": {"path": wix_source, "line": 1}}),
                        json.dumps({"kind": "domain", "normalized_value": "wixtoolset.org", "raw_value": "wixtoolset.org", "source_path": wix_source, "location": {"path": wix_source, "line": 2}}),
                        json.dumps({"kind": "domain", "normalized_value": "api.invo.enteldigital.cl", "raw_value": "api.invo.enteldigital.cl", "source_path": app_source, "location": {"path": app_source, "line": 3}}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            raw_urls.write_text(
                "\n".join(
                    [
                        json.dumps({"kind": "url", "normalized_value": "http://J", "raw_value": "http://J", "source_path": app_source, "location": {"path": app_source, "line": 4}}),
                        json.dumps({"kind": "url", "normalized_value": "http://crl3.digicert.com/DigiCert.crl0", "raw_value": "http://crl3.digicert.com/DigiCert.crl0", "source_path": wix_source, "location": {"path": wix_source, "line": 5}}),
                        json.dumps({"kind": "url", "normalized_value": "https://desktop-vc.invo-beta.enteldigital.cl/v1/updates/{{target}}", "raw_value": "https://desktop-vc.invo-beta.enteldigital.cl/v1/updates/{{target}}", "source_path": app_source, "location": {"path": app_source, "line": 6}}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            raw_endpoints.write_text(
                "\n".join(
                    [
                        json.dumps({"kind": "endpoint", "normalized_value": "/127.0.0.1:", "raw_value": "/127.0.0.1:", "source_path": app_source, "location": {"path": app_source, "line": 7}}),
                        json.dumps({"kind": "endpoint", "normalized_value": "/api/v1/health", "raw_value": "/api/v1/health", "source_path": app_source, "location": {"path": app_source, "line": 8}}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/INVODesk.msi", "type": "msi"},
                "artifacts": {
                    "observable_raw_paths": {
                        "domains": str(raw_domains),
                        "urls": str(raw_urls),
                        "endpoints": str(raw_endpoints),
                    }
                },
            }

            summary = _persist_observable_cleaned_inputs(report, {})
            cleaned_domains = [json.loads(line) for line in Path(report["artifacts"]["observable_cleaned_paths"]["domains"]).read_text(encoding="utf-8").splitlines()]
            cleaned_urls = [json.loads(line) for line in Path(report["artifacts"]["observable_cleaned_paths"]["urls"]).read_text(encoding="utf-8").splitlines()]
            cleaned_endpoints = [json.loads(line) for line in Path(report["artifacts"]["observable_cleaned_paths"]["endpoints"]).read_text(encoding="utf-8").splitlines()]

        self.assertEqual(summary["buckets"]["domains"]["cleaned_count"], 1)
        self.assertEqual(cleaned_domains[0]["normalized_value"], "api.invo.enteldigital.cl")
        self.assertEqual(summary["buckets"]["urls"]["cleaned_count"], 1)
        self.assertEqual(cleaned_urls[0]["normalized_value"], "https://desktop-vc.invo-beta.enteldigital.cl/v1/updates/{{target}}")
        self.assertEqual(summary["buckets"]["endpoints"]["cleaned_count"], 1)
        self.assertEqual(cleaned_endpoints[0]["normalized_value"], "/api/v1/health")

    def test_build_intelligence_category_payload_prefers_cleaned_observable_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path = Path(tmpdir) / "domains.jsonl"
            raw_path.write_text(
                json.dumps(
                    {
                        "kind": "domain",
                        "normalized_value": "developers.google.com",
                        "raw_value": "developers.google.com",
                        "source_path": "/tmp/app.conf",
                        "location": {"path": "/tmp/app.conf", "line": 1},
                        "evidence_snippet": "host=developers.google.com",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            cleaned_path = Path(tmpdir) / "domains_cleaned.jsonl"
            cleaned_path.write_text(
                json.dumps(
                    {
                        "kind": "domain",
                        "normalized_value": "apigba.acsimlab.cl",
                        "raw_value": "apigba.acsimlab.cl",
                        "source_path": "/tmp/app.conf",
                        "location": {"path": "/tmp/app.conf", "line": 2},
                        "evidence_snippet": "host=apigba.acsimlab.cl",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/app.apk", "type": "apk"},
                "artifacts": {
                    "observable_raw_paths": {"domains": str(raw_path)},
                    "observable_cleaned_paths": {"domains": str(cleaned_path)},
                },
                "observable_inventory": {"domains": [], "urls": [], "api_endpoints": [], "ips": [], "secrets": []},
                "observable_summary": {"total_observables": 1},
                "materialization_coverage": {"total_files": 1, "materialized_files": 1},
            }
            analysis = {"identity": {"label": "Demo APK"}, "limitations": []}

            payload = build_intelligence_category_payload(
                category="domains",
                report=report,
                analysis=analysis,
                config={"intelligence": {"max_observables_per_category": 2}},
            )

        self.assertEqual(payload["raw_path"], str(cleaned_path))
        self.assertEqual(payload["observable_count"], 1)
        self.assertEqual(payload["observables"][0]["normalized_value"], "apigba.acsimlab.cl")

    def test_build_intelligence_category_payload_prefers_raw_observable_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path = Path(tmpdir) / "domains.jsonl"
            raw_path.write_text(
                "\n".join(
                    [
                        json.dumps({"kind": "domain", "normalized_value": "api0.demo.example", "raw_value": "api0.demo.example", "source_path": "/tmp/app.conf", "location": {"path": "/tmp/app.conf", "line": 1}, "evidence_snippet": "host=api0.demo.example"}),
                        json.dumps({"kind": "domain", "normalized_value": "api1.demo.example", "raw_value": "api1.demo.example", "source_path": "/tmp/app.conf", "location": {"path": "/tmp/app.conf", "line": 2}, "evidence_snippet": "host=api1.demo.example"}),
                        json.dumps({"kind": "domain", "normalized_value": "api2.demo.example", "raw_value": "api2.demo.example", "source_path": "/tmp/app.conf", "location": {"path": "/tmp/app.conf", "line": 3}, "evidence_snippet": "host=api2.demo.example"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/app.apk", "type": "apk"},
                "artifacts": {"observable_raw_paths": {"domains": str(raw_path)}},
                "observable_inventory": {
                    "domains": [{"kind": "domain", "normalized_value": "inventory-only.example"}],
                    "urls": [],
                    "api_endpoints": [],
                    "ips": [],
                    "secrets": [],
                },
                "observable_summary": {"total_observables": 3},
                "materialization_coverage": {"total_files": 2, "materialized_files": 2},
            }
            analysis = {"identity": {"label": "Demo APK"}, "limitations": []}

            payload = build_intelligence_category_payload(
                category="domains",
                report=report,
                analysis=analysis,
                config={"intelligence": {"max_observables_per_category": 2}},
            )

        self.assertEqual(payload["observable_count"], 3)
        self.assertEqual(len(payload["observables"]), 3)
        self.assertEqual(payload["observables"][0]["normalized_value"], "api0.demo.example")
        self.assertEqual(payload["raw_path"], str(raw_path))
        self.assertIn("primary_location", payload["observables"][0])
        self.assertNotIn("locations", payload["observables"][0])
        self.assertEqual(payload["observables"][0]["additional_locations_count"], 0)

    def test_build_intelligence_category_payload_merges_legacy_subdomains(self) -> None:
        report = {
            "artifact": {"path": "/tmp/app.apk", "type": "apk"},
            "observable_inventory": {
                "domains": [{"kind": "domain", "normalized_value": f"api{i}.demo.example"} for i in range(4)],
                "subdomains": [{"kind": "subdomain", "normalized_value": "cdn.demo.example", "value": "cdn.demo.example"}],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "secrets": [],
            },
            "observable_summary": {"total_observables": 5},
            "materialization_coverage": {"total_files": 2, "materialized_files": 2},
        }
        analysis = {"identity": {"label": "Demo APK"}, "limitations": []}

        payload = build_intelligence_category_payload(
            category="domains",
            report=report,
            analysis=analysis,
            config={"intelligence": {"max_observables_per_category": 2}},
        )

        self.assertEqual(payload["observable_count"], 5)
        self.assertTrue(any(item["normalized_value"] == "cdn.demo.example" for item in payload["observables"]))

    def test_build_intelligence_category_payload_compacts_duplicate_locations(self) -> None:
        report = {
            "artifact": {"path": "/tmp/app.apk", "type": "apk"},
            "observable_inventory": {
                "domains": [
                    {
                        "kind": "domain",
                        "normalized_value": "api.demo.example",
                        "raw_value": "api.demo.example",
                        "source_path": "/tmp/rootfs/etc/app.conf",
                        "location": {"path": "/tmp/rootfs/etc/app.conf", "line": 3},
                        "snippet": {"text": "host=api.demo.example", "start_line": 3, "focus_line": 3},
                    },
                    {
                        "kind": "domain",
                        "normalized_value": "api.demo.example",
                        "raw_value": "api.demo.example",
                        "source_path": "/tmp/rootfs/etc/other.conf",
                        "location": {"path": "/tmp/rootfs/etc/other.conf", "line": 8},
                        "snippet": {"text": "endpoint=api.demo.example", "start_line": 8, "focus_line": 8},
                    },
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "secrets": [],
            },
            "observable_summary": {"total_observables": 2},
            "materialization_coverage": {"total_files": 2, "materialized_files": 2},
        }
        analysis = {"identity": {"label": "Demo APK"}, "limitations": []}

        payload = build_intelligence_category_payload(
            category="domains",
            report=report,
            analysis=analysis,
            config={"intelligence": {"max_observables_per_category": 2}},
        )

        self.assertEqual(payload["observable_count"], 1)
        observable = payload["observables"][0]
        self.assertEqual(observable["primary_location"]["path"], "/tmp/rootfs/etc/app.conf")
        self.assertEqual(observable["additional_locations_count"], 1)

    def test_build_intelligence_category_payload_filters_platform_source_noise(self) -> None:
        report = {
            "artifact": {"path": "/tmp/fw.zip", "type": "firmware"},
            "observable_inventory": {
                "domains": [
                    {
                        "kind": "domain",
                        "normalized_value": "dither.noise.ch",
                        "raw_value": "dither.noise.ch",
                        "source_path": "/tmp/fw/script-results/tool-outputs/android-ota/embedded-elf/06-libamffmpeg/strings.txt",
                        "location": {
                            "path": "/tmp/fw/script-results/tool-outputs/android-ota/embedded-elf/06-libamffmpeg/strings.txt",
                            "line": 20355,
                        },
                        "evidence_snippet": "s->dither.noise.ch_count == preout->ch_count",
                    },
                    {
                        "kind": "domain",
                        "normalized_value": "telemetry.entel.sgc-services.com",
                        "raw_value": "telemetry.entel.sgc-services.com",
                        "source_path": "/tmp/fw/readable/rootfs/system/priv-app/SgcAnalyticsAgent/SgcAnalyticsAgent.apk",
                        "location": {
                            "path": "/tmp/fw/readable/rootfs/system/priv-app/SgcAnalyticsAgent/SgcAnalyticsAgent.apk",
                            "line": 44,
                        },
                        "evidence_snippet": "base_url=telemetry.entel.sgc-services.com",
                    },
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "secrets": [],
            },
            "observable_summary": {"total_observables": 2},
        }
        analysis = {"identity": {"label": "fw-demo"}, "limitations": []}

        payload = build_intelligence_category_payload(
            category="domains",
            report=report,
            analysis=analysis,
            config={"intelligence": {"max_observables_per_category": 2}},
        )

        self.assertEqual(payload["observable_count"], 1)
        self.assertEqual(payload["observables"][0]["normalized_value"], "telemetry.entel.sgc-services.com")
        self.assertEqual(payload["source_filter_summary"]["filtered_count"], 1)
        self.assertEqual(payload["source_filter_summary"]["reasons"]["code_symbol_domain_token"], 1)

    def test_build_intelligence_category_payload_enriches_endpoints_with_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            source_path = Path(tmpdir) / "strings.txt"
            source_path.write_text(
                "\n".join(
                    [
                        "GET /registries HTTP/1.1",
                        "Host: homolog.beegol.com",
                        "Content-Type: application/json",
                        "https://homolog.beegol.com/registries",
                        "beegol/agents/status/",
                        "mq_url",
                        "mq_port",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            raw_path = Path(tmpdir) / "endpoints.jsonl"
            raw_path.write_text(
                json.dumps(
                    {
                        "kind": "endpoint",
                        "normalized_value": "/registries",
                        "raw_value": "/registries",
                        "source_path": str(source_path),
                        "location": {"path": str(source_path), "line": 1},
                        "evidence_snippet": "GET /registries HTTP/1.1",
                        "protocol_hint": "http",
                        "endpoint_shape": "relative_path",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/agent.tar.gz", "type": "firmware"},
                "artifacts": {
                    "persisted_dir": tmpdir,
                    "observable_raw_paths": {"endpoints": str(raw_path)},
                },
                "observable_inventory": {"domains": [], "urls": [], "endpoints": [], "ips": [], "secrets": []},
                "observable_summary": {"total_observables": 1},
            }
            analysis = {"identity": {"label": "Demo Agent"}, "limitations": []}

            payload = build_intelligence_category_payload(
                category="endpoints",
                report=report,
                analysis=analysis,
                config={"intelligence": {"endpoint_reconstruction": {"max_source_bytes": 4096, "max_snippet_lines": 32}}},
            )

            observable = payload["observables"][0]
            self.assertEqual(observable["context_status"], "analyzed")
            self.assertIn("GET", observable["http_methods"])
            self.assertTrue(any("Host:" in item for item in observable["http_headers"]))
            self.assertIn("homolog.beegol.com", observable["nearby_hosts"])
            self.assertEqual(Path(report["artifacts"]["endpoint_context_path"]).name, "endpoints_context.jsonl")

    def test_build_intelligence_category_payload_marks_heavy_endpoint_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            source_path = Path(tmpdir) / "heavy.txt"
            source_path.write_text("X" * 5000, encoding="utf-8")
            raw_path = Path(tmpdir) / "endpoints.jsonl"
            raw_path.write_text(
                json.dumps(
                    {
                        "kind": "endpoint",
                        "normalized_value": "https://api.demo.example/v1/devices",
                        "raw_value": "https://api.demo.example/v1/devices",
                        "source_path": str(source_path),
                        "location": {"path": str(source_path), "line": 1},
                        "evidence_snippet": "https://api.demo.example/v1/devices",
                        "protocol_hint": "http",
                        "endpoint_shape": "absolute_url",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/app.apk", "type": "apk"},
                "artifacts": {
                    "persisted_dir": tmpdir,
                    "observable_raw_paths": {"endpoints": str(raw_path)},
                },
                "observable_inventory": {"domains": [], "urls": [], "endpoints": [], "ips": [], "secrets": []},
                "observable_summary": {"total_observables": 1},
            }
            analysis = {"identity": {"label": "Demo APK"}, "limitations": []}

            payload = build_intelligence_category_payload(
                category="endpoints",
                report=report,
                analysis=analysis,
                config={"intelligence": {"endpoint_reconstruction": {"max_source_bytes": 64}}},
            )

            observable = payload["observables"][0]
            self.assertEqual(observable["context_status"], "heavy_source_skipped")
            self.assertIn("demasiado pesado", observable["context_warning"])

    def test_run_intelligence_pipeline_falls_back_deterministically(self) -> None:
        report = {
            "artifact": {"path": "/tmp/fw.zip", "type": "firmware", "artifact_name": "fw-demo"},
            "observable_inventory": {
                "domains": [
                    {
                        "kind": "domain",
                        "normalized_value": "api.demo.example",
                        "raw_value": "api.demo.example",
                        "source_path": "/tmp/rootfs/etc/app.conf",
                        "location": {"path": "/tmp/rootfs/etc/app.conf", "line": 2},
                        "snippet": {"text": "base_url=api.demo.example", "start_line": 2, "focus_line": 2},
                    }
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [
                    {
                        "kind": "ip",
                        "normalized_value": "10.0.0.1",
                        "raw_value": "10.0.0.1",
                        "source_path": "/tmp/rootfs/etc/app.conf",
                        "location": {"path": "/tmp/rootfs/etc/app.conf", "line": 3},
                        "classification": "private",
                    }
                ],
                "secrets": [
                    {
                        "kind": "api_key",
                        "normalized_value": "AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw",
                        "raw_value": "AIzaSyBujbW7mXLOQ8ms7GG0-07SvkE0MojAwzw",
                        "source_path": "/tmp/rootfs/etc/app.conf",
                        "location": {"path": "/tmp/rootfs/etc/app.conf", "line": 4},
                    }
                ],
            },
            "observable_summary": {"total_observables": 3},
            "materialization_coverage": {"total_files": 3, "materialized_files": 3},
        }
        analysis = {"identity": {"label": "fw-demo"}, "limitations": []}

        with patch("scanner_core.intelligence_runner.run_codex_intelligence_review", return_value={"final_text": "not-json"}), patch(
            "scanner_core.intelligence_runner.run_codex_intelligence_summary",
            return_value={"final_text": "not-json"},
        ):
            result = run_intelligence_pipeline(
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                report=report,
                analysis=analysis,
                analysis_context="Firmware demo",
                emit_event=None,
                config={"intelligence": {"enabled": True, "execution_policy": "conditional", "max_observables_per_category": 8}},
            )

        self.assertIn("domains", result["reviews"])
        self.assertIn("ips", result["reviews"])
        self.assertIn("secrets", result["reviews"])
        self.assertEqual(result["summary"]["source"], "deterministic")
        self.assertTrue(result["summary"]["top_validated"])
        self.assertEqual(result["reviews"]["domains"]["selected_count"], 1)
        self.assertEqual(result["reviews"]["secrets"]["selected"][0]["primary_location"]["line"], 4)

    def test_run_intelligence_pipeline_emits_all_prefilters_before_ai_reviews(self) -> None:
        observable = {
            "kind": "observable",
            "normalized_value": "api.demo.example",
            "raw_value": "api.demo.example",
            "source_path": "/tmp/rootfs/etc/app.conf",
            "location": {"path": "/tmp/rootfs/etc/app.conf", "line": 2},
            "evidence_snippet": "base_url=api.demo.example",
        }
        report = {
            "artifact": {"path": "/tmp/fw.zip", "type": "firmware", "artifact_name": "fw-demo"},
            "observable_inventory": {
                "domains": [{**observable, "kind": "domain"}],
                "urls": [{**observable, "kind": "url", "normalized_value": "https://api.demo.example/v1"}],
                "endpoints": [{**observable, "kind": "endpoint", "normalized_value": "/v1/devices"}],
                "ips": [{**observable, "kind": "ip", "normalized_value": "203.0.113.10", "classification": "public"}],
                "secrets": [{**observable, "kind": "api_key", "normalized_value": "demo-secret"}],
            },
            "observable_summary": {"total_observables": 5},
            "materialization_coverage": {"total_files": 3, "materialized_files": 3},
        }
        analysis = {"identity": {"label": "fw-demo"}, "limitations": []}
        events: list[str] = []

        def emit_event(kind, phase, title, message, tool=None, severity="info", payload=None):
            if kind == "job.phase_changed":
                events.append(phase)

        def fake_prefilter(bucket, report, payload, profile):
            candidate = dict(list(payload.get("observables") or [{}])[0])
            return {
                "bucket": bucket,
                "raw_path": str(payload.get("raw_path") or ""),
                "review": [],
                "skipped": [],
                "accepted": [],
                "needs_ai_candidates": [candidate],
                "metrics": {
                    "profile": profile,
                    "raw_count": 1,
                    "skipped_known_noise_count": 0,
                    "accepted_deterministically_count": 0,
                    "sent_to_ai_count": 1,
                    "selected_by_ai_count": 0,
                    "discarded_by_ai_count": 0,
                    "payload_bytes_total": 0,
                    "chunk_count": 0,
                },
            }

        with patch("scanner_core.intelligence_runner._prefilter_bucket", side_effect=fake_prefilter), patch(
            "scanner_core.intelligence_runner.run_codex_intelligence_review",
            return_value={"final_text": "not-json"},
        ), patch(
            "scanner_core.intelligence_runner.run_codex_intelligence_summary",
            return_value={"final_text": "not-json"},
        ):
            run_intelligence_pipeline(
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                report=report,
                analysis=analysis,
                analysis_context="Firmware demo",
                emit_event=emit_event,
                config={"intelligence": {"enabled": True, "execution_policy": "conditional", "max_observables_per_category": 8}},
            )

        self.assertEqual(
            events[:10],
            [
                "observable_prefilter_domains",
                "observable_prefilter_urls",
                "observable_prefilter_endpoints",
                "observable_prefilter_ips",
                "observable_prefilter_secrets",
                "intelligence_review_domains",
                "intelligence_review_urls",
                "intelligence_review_endpoints",
                "intelligence_review_ips",
                "intelligence_review_secrets",
            ],
        )

    def test_run_intelligence_pipeline_chunks_payload_by_bytes(self) -> None:
        report = {
            "artifact": {"path": "/tmp/fw.zip", "type": "firmware", "artifact_name": "fw-demo"},
            "observable_inventory": {
                "domains": [
                    {
                        "kind": "domain",
                        "normalized_value": f"cdn{index}.demo.example",
                        "raw_value": f"cdn{index}.demo.example",
                        "source_path": f"/tmp/rootfs/etc/app{index}.conf",
                        "location": {"path": f"/tmp/rootfs/etc/app{index}.conf", "line": index + 1},
                        "snippet": {
                            "text": f"domain=cdn{index}.demo.example;" + ("x" * 160),
                            "start_line": index + 1,
                            "focus_line": index + 1,
                        },
                    }
                    for index in range(4)
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "secrets": [],
            },
            "observable_summary": {"total_observables": 4},
            "materialization_coverage": {"total_files": 4, "materialized_files": 4},
        }
        analysis = {"identity": {"label": "fw-demo"}, "limitations": []}
        payload_sizes: list[int] = []

        def fake_review(**kwargs):
            payload_sizes.append(len(json.dumps(kwargs["payload"], ensure_ascii=True).encode("utf-8")))
            return {"final_text": "not-json"}

        with patch("scanner_core.intelligence_runner.run_codex_intelligence_review", side_effect=fake_review), patch(
            "scanner_core.intelligence_runner.run_codex_intelligence_summary",
            return_value={"final_text": "not-json"},
        ):
            result = run_intelligence_pipeline(
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                report=report,
                analysis=analysis,
                analysis_context="Firmware demo",
                emit_event=None,
                config={
                    "intelligence": {
                        "enabled": True,
                        "execution_policy": "conditional",
                        "max_observables_per_category": 24,
                        "max_payload_bytes_per_agent": 1200,
                    }
                },
            )

        self.assertGreater(len(payload_sizes), 1)
        self.assertTrue(all(size <= 1200 for size in payload_sizes))
        self.assertEqual(result["reviews"]["domains"]["reviewed_count"], 4)

    def test_run_intelligence_pipeline_prefilters_known_namespace_noise(self) -> None:
        report = {
            "artifact": {"path": "/tmp/app.apk", "type": "apk", "artifact_name": "demo.apk"},
            "observable_inventory": {
                "domains": [
                    {
                        "kind": "domain",
                        "normalized_value": "androidx.fragment.app",
                        "raw_value": "androidx.fragment.app",
                        "source_path": "/tmp/readable/jadx/sources/androidx/fragment/app/BackStackRecord.java",
                        "location": {
                            "path": "/tmp/readable/jadx/sources/androidx/fragment/app/BackStackRecord.java",
                            "line": 1,
                        },
                        "snippet": {
                            "text": "package androidx.fragment.app;",
                            "start_line": 1,
                            "focus_line": 1,
                        },
                    }
                ],
                "urls": [],
                "api_endpoints": [],
                "ips": [],
                "secrets": [],
            },
            "observable_summary": {"total_observables": 1, "domains_count": 1},
        }
        analysis = {"identity": {"label": "demo.apk"}, "limitations": []}

        with patch("scanner_core.intelligence_runner.run_codex_intelligence_review") as mocked_review, patch(
            "scanner_core.intelligence_runner.run_codex_intelligence_summary",
            return_value={"final_text": "not-json"},
        ):
            result = run_intelligence_pipeline(
                artifact_type="apk",
                artifact_path=Path("/tmp/app.apk"),
                report=report,
                analysis=analysis,
                analysis_context="APK demo",
                emit_event=None,
                config={"intelligence": {"enabled": True, "execution_policy": "conditional"}},
            )

        mocked_review.assert_not_called()
        self.assertEqual(result["prefilter_summary"]["buckets"]["domains"]["skipped_known_noise_count"], 1)
        self.assertEqual(result["reviews"]["domains"]["selected_count"], 0)
        self.assertEqual(result["reviews"]["domains"]["discarded_count"], 1)

    def test_run_intelligence_pipeline_persists_cleaned_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path = Path(tmpdir) / "domains.jsonl"
            raw_path.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "developers.google.com",
                                "raw_value": "developers.google.com",
                                "source_path": "/tmp/readable/jadx/sources/docs.java",
                                "location": {"path": "/tmp/readable/jadx/sources/docs.java", "line": 1},
                                "evidence_snippet": "visit developers.google.com",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "apigba.acsimlab.cl",
                                "raw_value": "apigba.acsimlab.cl",
                                "source_path": "/tmp/readable/jadx/sources/config.java",
                                "location": {"path": "/tmp/readable/jadx/sources/config.java", "line": 2},
                                "evidence_snippet": "BASE_URL = apigba.acsimlab.cl",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/app.apk", "type": "apk", "artifact_name": "demo.apk"},
                "artifacts": {"observable_raw_paths": {"domains": str(raw_path)}},
                "observable_inventory": {"domains": [], "urls": [], "api_endpoints": [], "ips": [], "secrets": []},
                "observable_summary": {"total_observables": 2, "domains_count": 2},
            }
            analysis = {"identity": {"label": "demo.apk"}, "limitations": []}

            result = run_intelligence_pipeline(
                artifact_type="apk",
                artifact_path=Path("/tmp/app.apk"),
                report=report,
                analysis=analysis,
                analysis_context="APK demo",
                emit_event=None,
                config={
                    "intelligence": {
                        "enabled": False,
                        "observable_cleaning": {
                            "ignore_exact_domains": ["developers.google.com"],
                            "ignore_domain_patterns": [],
                        },
                    }
                },
            )

            cleaned_path = Path(report["artifacts"]["observable_cleaned_paths"]["domains"])
            cleaned_lines = [line for line in cleaned_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertTrue(cleaned_path.exists())
            self.assertEqual(len(cleaned_lines), 1)
            self.assertIn("apigba.acsimlab.cl", cleaned_lines[0])
            self.assertEqual(result["observable_cleaning_summary"]["buckets"]["domains"]["raw_count"], 2)
            self.assertEqual(result["observable_cleaning_summary"]["buckets"]["domains"]["cleaned_count"], 1)
            self.assertEqual(result["observable_cleaning_summary"]["buckets"]["domains"]["filtered_count"], 1)

    def test_run_intelligence_pipeline_persists_cleaned_inputs_with_source_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path = Path(tmpdir) / "domains.jsonl"
            raw_path.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "dither.noise.ch",
                                "raw_value": "dither.noise.ch",
                                "source_path": f"{tmpdir}/script-results/tool-outputs/android-ota/embedded-elf/06-libamffmpeg/strings.txt",
                                "location": {
                                    "path": f"{tmpdir}/script-results/tool-outputs/android-ota/embedded-elf/06-libamffmpeg/strings.txt",
                                    "line": 20355,
                                },
                                "evidence_snippet": "s->dither.noise.ch_count == preout->ch_count",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "0www.entrust.net",
                                "raw_value": "0www.entrust.net",
                                "source_path": f"{tmpdir}/readable/rootfs/product/app/GoogleCalendarSyncAdapter/GoogleCalendarSyncAdapter.apk",
                                "location": {
                                    "path": f"{tmpdir}/readable/rootfs/product/app/GoogleCalendarSyncAdapter/GoogleCalendarSyncAdapter.apk",
                                    "line": 70,
                                },
                                "evidence_snippet": "certificate subject 0www.entrust.net",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "ocsp.entrust.net",
                                "raw_value": "ocsp.entrust.net",
                                "source_path": f"{tmpdir}/readable/rootfs/system/etc/security/cacerts/00673b5b.0",
                                "location": {
                                    "path": f"{tmpdir}/readable/rootfs/system/etc/security/cacerts/00673b5b.0",
                                    "line": 12,
                                },
                                "evidence_snippet": "OCSP - URI:http://ocsp.entrust.net",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "telemetry.entel.sgc-services.com",
                                "raw_value": "telemetry.entel.sgc-services.com",
                                "source_path": f"{tmpdir}/readable/rootfs/system/priv-app/SgcAnalyticsAgent/SgcAnalyticsAgent.apk",
                                "location": {
                                    "path": f"{tmpdir}/readable/rootfs/system/priv-app/SgcAnalyticsAgent/SgcAnalyticsAgent.apk",
                                    "line": 44,
                                },
                                "evidence_snippet": "base_url=telemetry.entel.sgc-services.com",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "storage.googleapis.com",
                                "raw_value": "storage.googleapis.com",
                                "source_path": f"{tmpdir}/readable/materialized/Launcher.apk/google/api/resource.proto",
                                "location": {
                                    "path": f"{tmpdir}/readable/materialized/Launcher.apk/google/api/resource.proto",
                                    "line": 9,
                                },
                                "evidence_snippet": "// Example: storage.googleapis.com/Bucket",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "entel-apps-5c240.appspot.com",
                                "raw_value": "entel-apps-5c240.appspot.com",
                                "source_path": f"{tmpdir}/readable/materialized/Launcher.apk/resources.arsc",
                                "location": {
                                    "path": f"{tmpdir}/readable/materialized/Launcher.apk/resources.arsc",
                                    "line": 20,
                                },
                                "evidence_snippet": "backend host entel-apps-5c240.appspot.com",
                            }
                        ),
                        json.dumps(
                            {
                                "kind": "domain",
                                "normalized_value": "a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com",
                                "raw_value": "a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com",
                                "source_path": f"{tmpdir}/readable/rootfs/system/bin/sana_worker",
                                "location": {
                                    "path": f"{tmpdir}/readable/rootfs/system/bin/sana_worker",
                                    "line": 8,
                                },
                                "evidence_snippet": "mqtt broker a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            report = {
                "artifact": {"path": "/tmp/fw.zip", "type": "firmware", "artifact_name": "fw-demo"},
                "artifacts": {"observable_raw_paths": {"domains": str(raw_path)}},
                "apk_inventory": [
                    {
                        "path": f"{tmpdir}/readable/rootfs/product/app/GoogleCalendarSyncAdapter/GoogleCalendarSyncAdapter.apk",
                        "relative_path": "readable/rootfs/product/app/GoogleCalendarSyncAdapter/GoogleCalendarSyncAdapter.apk",
                        "name": "GoogleCalendarSyncAdapter.apk",
                        "package_name": "com.google.android.syncadapters.calendar",
                        "excluded_from_review": True,
                        "reviewable": False,
                    }
                ],
                "observable_inventory": {"domains": [], "urls": [], "api_endpoints": [], "ips": [], "secrets": []},
                "observable_summary": {"total_observables": 7, "domains_count": 7},
            }
            analysis = {"identity": {"label": "fw-demo"}, "limitations": []}

            result = run_intelligence_pipeline(
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                report=report,
                analysis=analysis,
                analysis_context="Firmware demo",
                emit_event=None,
                config={"intelligence": {"enabled": False}},
            )

            cleaned_path = Path(report["artifacts"]["observable_cleaned_paths"]["domains"])
            cleaned_text = cleaned_path.read_text(encoding="utf-8")
            self.assertIn("telemetry.entel.sgc-services.com", cleaned_text)
            self.assertIn("entel-apps-5c240.appspot.com", cleaned_text)
            self.assertIn("a3e1brqict2yea-ats.iot.us-east-2.amazonaws.com", cleaned_text)
            self.assertNotIn("dither.noise.ch", cleaned_text)
            self.assertNotIn("0www.entrust.net", cleaned_text)
            self.assertNotIn("ocsp.entrust.net", cleaned_text)
            self.assertNotIn("storage.googleapis.com", cleaned_text)
            bucket_summary = result["observable_cleaning_summary"]["buckets"]["domains"]
            self.assertEqual(bucket_summary["raw_count"], 7)
            self.assertEqual(bucket_summary["cleaned_count"], 3)
            self.assertEqual(bucket_summary["source_filtered_count"], 4)
            self.assertEqual(bucket_summary["source_filter_reasons"]["code_symbol_domain_token"], 1)
            self.assertEqual(bucket_summary["source_filter_reasons"]["excluded_apk_policy"], 1)
            self.assertEqual(bucket_summary["source_filter_reasons"]["platform_reference_artifact"], 1)
            self.assertEqual(bucket_summary["source_filter_reasons"]["library_or_api_reference_artifact"], 1)

    def test_run_intelligence_pipeline_filters_cleaned_value_noise_without_dropping_cloud_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_root = Path(tmpdir) / "script-results" / "observables" / "raw"
            raw_root.mkdir(parents=True)
            source_path = f"{tmpdir}/readable/custom/source.txt"
            raw_payloads = {
                "domains": [
                    {"kind": "domain", "normalized_value": "pool.ntp.org", "raw_value": "pool.ntp.org"},
                    {"kind": "domain", "normalized_value": "android.permission.net", "raw_value": "android.permission.net"},
                    {"kind": "domain", "normalized_value": "com.example.app", "raw_value": "com.example.app"},
                    {"kind": "domain", "normalized_value": "mycomp.test.com", "raw_value": "mycomp.test.com"},
                    {"kind": "domain", "normalized_value": "www.color.org", "raw_value": "www.color.org"},
                    {"kind": "domain", "normalized_value": "index.crates.io", "raw_value": "index.crates.io"},
                    {"kind": "domain", "normalized_value": "mod.rs", "raw_value": "mod.rs"},
                    {"kind": "domain", "normalized_value": "Object.defineProperty", "raw_value": "Object.defineProperty"},
                    {"kind": "domain", "normalized_value": "VERSION.dll", "raw_value": "VERSION.dll"},
                    {"kind": "domain", "normalized_value": "www.digicert.com", "raw_value": "www.digicert.com"},
                    {
                        "kind": "domain",
                        "normalized_value": "downloads.webmproject.org",
                        "raw_value": "downloads.webmproject.org",
                    },
                    {"kind": "domain", "normalized_value": "storage.googleapis.com", "raw_value": "storage.googleapis.com"},
                    {"kind": "domain", "normalized_value": "cwip-shaka-proxy.appspot.com", "raw_value": "cwip-shaka-proxy.appspot.com"},
                    {"kind": "domain", "normalized_value": "proxy.uat.widevine.com", "raw_value": "proxy.uat.widevine.com"},
                    {"kind": "domain", "normalized_value": "vastsynthesizer.appspot.com", "raw_value": "vastsynthesizer.appspot.com"},
                    {"kind": "domain", "normalized_value": "api.invo.enteldigital.cl", "raw_value": "api.invo.enteldigital.cl"},
                ],
                "urls": [
                    {"kind": "url", "normalized_value": "http://b/139348610", "raw_value": "http://b/139348610"},
                    {"kind": "url", "normalized_value": "http://127.0.0.1:8080/payload", "raw_value": "http://127.0.0.1:8080/payload"},
                    {
                        "kind": "url",
                        "normalized_value": "https://storage.googleapis.com/exoplayer-test-media-1/play.mp4",
                        "raw_value": "https://storage.googleapis.com/exoplayer-test-media-1/play.mp4",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://storage.googleapis.com/shaka-demo-assets/angel-one-clearkey/dash.mpd",
                        "raw_value": "https://storage.googleapis.com/shaka-demo-assets/angel-one-clearkey/dash.mpd",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://pubads.g.doubleclick.net/gampad/ads?iu=/external/ad_rule_samples",
                        "raw_value": "https://pubads.g.doubleclick.net/gampad/ads?iu=/external/ad_rule_samples",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://docs.rs/getrandom#nodejs-es-module-supportCalling",
                        "raw_value": "https://docs.rs/getrandom#nodejs-es-module-supportCalling",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://developer.microsoft.com/en-us/microsoft-edge/webview2",
                        "raw_value": "https://developer.microsoft.com/en-us/microsoft-edge/webview2",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://dummy.test/placeholder",
                        "raw_value": "https://dummy.test/placeholder",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://storage.googleapis.com/operator-bucket/config.json",
                        "raw_value": "https://storage.googleapis.com/operator-bucket/config.json",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://api.invo.enteldigital.cl/api/v1/issued-documents",
                        "raw_value": "https://api.invo.enteldigital.cl/api/v1/issued-documents",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://cwip-shaka-proxy.appspot.com/clearkey?demo=1",
                        "raw_value": "https://cwip-shaka-proxy.appspot.com/clearkey?demo=1",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://proxy.uat.widevine.com/proxy?provider=widevine_test",
                        "raw_value": "https://proxy.uat.widevine.com/proxy?provider=widevine_test",
                    },
                    {
                        "kind": "url",
                        "normalized_value": "https://vastsynthesizer.appspot.com/midroll-large",
                        "raw_value": "https://vastsynthesizer.appspot.com/midroll-large",
                    },
                ],
                "endpoints": [
                    {"kind": "endpoint", "normalized_value": "0Lcom/sagemcom/sgcanalyticsagent/MqttScheduler", "raw_value": "0Lcom/sagemcom/sgcanalyticsagent/MqttScheduler"},
                    {"kind": "endpoint", "normalized_value": "android/media/tv/tuner/filter/DownloadEvent", "raw_value": "android/media/tv/tuner/filter/DownloadEvent"},
                    {"kind": "endpoint", "normalized_value": "peer/initiator", "raw_value": "peer/initiator"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "events/binder/binder_lock", "raw_value": "events/binder/binder_lock"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "tracing/events/binder/binder_lock", "raw_value": "tracing/events/binder/binder_lock"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "config/usb_gadget/g1/bDeviceClass", "raw_value": "config/usb_gadget/g1/bDeviceClass"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "kernel/time/clockevents.c", "raw_value": "kernel/time/clockevents.c"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "firmware/devicetree/base/avf", "raw_value": "firmware/devicetree/base/avf"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "15s/device/driver", "raw_value": "15s/device/driver"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "Lpt/multiverso/t4hblelibrary/requests/T4HDeviceRequest", "raw_value": "Lpt/multiverso/t4hblelibrary/requests/T4HDeviceRequest"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "bootable/recovery/install/wipe_device.cpp", "raw_value": "bootable/recovery/install/wipe_device.cpp"},
                    {"kind": "endpoint", "endpoint_shape": "topic", "protocol_hint": "mqtt", "normalized_value": "www.googleapis.com/certificateprovisioning/v1/devicecertificates", "raw_value": "www.googleapis.com/certificateprovisioning/v1/devicecertificates"},
                    {
                        "kind": "endpoint",
                        "normalized_value": "Versionwchar_sizemin_enum_sizers_allocationaallocnullElemreturnElemrs_retvalsizeOfdprsGetElementAteSizersSetElementAt/frameworks/rs/script_api/include",
                        "raw_value": "Versionwchar_sizemin_enum_sizers_allocationaallocnullElemreturnElemrs_retvalsizeOfdprsGetElementAteSizersSetElementAt/frameworks/rs/script_api/include",
                    },
                    {"kind": "endpoint", "normalized_value": "/res/drawable/icon.png", "raw_value": "/res/drawable/icon.png"},
                    {"kind": "endpoint", "normalized_value": "/source.android.com/devices/tech/debug/gwp-asan", "raw_value": "/source.android.com/devices/tech/debug/gwp-asan"},
                    {
                        "kind": "endpoint",
                        "normalized_value": "/storage.googleapis.com/exoplayer-test-media-1/play.mp4",
                        "raw_value": "/storage.googleapis.com/exoplayer-test-media-1/play.mp4",
                    },
                    {
                        "kind": "endpoint",
                        "normalized_value": "/rest.server.prod.frontsota.sgctelen.com/rest/v2/checkUpdates",
                        "raw_value": "/rest.server.prod.frontsota.sgctelen.com/rest/v2/checkUpdates",
                    },
                    {
                        "kind": "endpoint",
                        "normalized_value": "/proxy.uat.widevine.com/proxy?provider=widevine_test",
                        "raw_value": "/proxy.uat.widevine.com/proxy?provider=widevine_test",
                    },
                    {
                        "kind": "endpoint",
                        "endpoint_shape": "absolute_url",
                        "protocol_hint": "http",
                        "normalized_value": "https://www.googleapis.com/certificateprovisioning/v1/devicecertificates/create?key=AIzaSyDemo",
                        "raw_value": "https://www.googleapis.com/certificateprovisioning/v1/devicecertificates/create?key=AIzaSyDemo",
                    },
                ],
            }
            raw_paths: dict[str, str] = {}
            for bucket, rows in raw_payloads.items():
                path = raw_root / f"{bucket}.jsonl"
                with path.open("w", encoding="utf-8") as handle:
                    for row in rows:
                        row = {
                            **row,
                            "source_path": source_path,
                            "location": {"path": source_path, "line": 1},
                        }
                        handle.write(json.dumps(row) + "\n")
                raw_paths[bucket] = str(path)

            report = {
                "artifact": {"path": "/tmp/fw.zip", "type": "firmware", "artifact_name": "fw-demo"},
                "artifacts": {"observable_raw_paths": raw_paths},
                "observable_inventory": {"domains": [], "urls": [], "endpoints": [], "ips": [], "secrets": []},
                "observable_summary": {"total_observables": 19},
            }
            analysis = {"identity": {"label": "fw-demo"}, "limitations": []}

            result = run_intelligence_pipeline(
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                report=report,
                analysis=analysis,
                analysis_context="Firmware demo",
                emit_event=None,
                config={"intelligence": {"enabled": False}},
            )

            cleaned = {
                bucket: Path(report["artifacts"]["observable_cleaned_paths"][bucket]).read_text(encoding="utf-8")
                for bucket in ("domains", "urls", "endpoints")
            }
            self.assertNotIn("pool.ntp.org", cleaned["domains"])
            self.assertNotIn("android.permission.net", cleaned["domains"])
            self.assertNotIn("com.example.app", cleaned["domains"])
            self.assertNotIn("mycomp.test.com", cleaned["domains"])
            self.assertNotIn("www.color.org", cleaned["domains"])
            self.assertNotIn("index.crates.io", cleaned["domains"])
            self.assertNotIn("mod.rs", cleaned["domains"])
            self.assertNotIn("Object.defineProperty", cleaned["domains"])
            self.assertNotIn("VERSION.dll", cleaned["domains"])
            self.assertNotIn("www.digicert.com", cleaned["domains"])
            self.assertNotIn("downloads.webmproject.org", cleaned["domains"])
            self.assertIn("storage.googleapis.com", cleaned["domains"])
            self.assertIn("cwip-shaka-proxy.appspot.com", cleaned["domains"])
            self.assertIn("proxy.uat.widevine.com", cleaned["domains"])
            self.assertIn("vastsynthesizer.appspot.com", cleaned["domains"])
            self.assertIn("api.invo.enteldigital.cl", cleaned["domains"])

            self.assertNotIn("http://b/139348610", cleaned["urls"])
            self.assertNotIn("http://127.0.0.1:8080/payload", cleaned["urls"])
            self.assertNotIn("exoplayer-test-media-1", cleaned["urls"])
            self.assertNotIn("shaka-demo-assets", cleaned["urls"])
            self.assertNotIn("external/ad_rule_samples", cleaned["urls"])
            self.assertNotIn("docs.rs", cleaned["urls"])
            self.assertNotIn("microsoft-edge/webview2", cleaned["urls"])
            self.assertNotIn("dummy.test", cleaned["urls"])
            self.assertIn("operator-bucket/config.json", cleaned["urls"])
            self.assertIn("api.invo.enteldigital.cl/api/v1/issued-documents", cleaned["urls"])
            self.assertIn("cwip-shaka-proxy.appspot.com", cleaned["urls"])
            self.assertIn("proxy.uat.widevine.com", cleaned["urls"])
            self.assertIn("vastsynthesizer.appspot.com", cleaned["urls"])

            self.assertNotIn("0Lcom/sagemcom", cleaned["endpoints"])
            self.assertNotIn("android/media/tv", cleaned["endpoints"])
            self.assertNotIn("peer/initiator", cleaned["endpoints"])
            self.assertNotIn("events/binder", cleaned["endpoints"])
            self.assertNotIn("tracing/events", cleaned["endpoints"])
            self.assertNotIn("config/usb_gadget", cleaned["endpoints"])
            self.assertNotIn("kernel/time", cleaned["endpoints"])
            self.assertNotIn("firmware/devicetree", cleaned["endpoints"])
            self.assertNotIn("15s/device/driver", cleaned["endpoints"])
            self.assertNotIn("Lpt/multiverso", cleaned["endpoints"])
            self.assertNotIn("bootable/recovery", cleaned["endpoints"])
            self.assertNotIn('"www.googleapis.com/certificateprovisioning/v1/devicecertificates"', cleaned["endpoints"])
            self.assertNotIn("Versionwchar", cleaned["endpoints"])
            self.assertNotIn("/res/drawable/icon.png", cleaned["endpoints"])
            self.assertNotIn("/source.android.com", cleaned["endpoints"])
            self.assertNotIn("exoplayer-test-media-1", cleaned["endpoints"])
            self.assertIn("rest.server.prod.frontsota.sgctelen.com", cleaned["endpoints"])
            self.assertIn("proxy.uat.widevine.com", cleaned["endpoints"])
            self.assertIn("www.googleapis.com/certificateprovisioning/v1/devicecertificates/create", cleaned["endpoints"])
            self.assertGreater(result["observable_cleaning_summary"]["buckets"]["endpoints"]["value_filtered_count"], 0)
            value_reasons = result["observable_cleaning_summary"]["buckets"]["endpoints"]["value_filter_reasons"]
            self.assertGreater(value_reasons.get("platform_namespace", 0), 0)
            self.assertGreater(value_reasons.get("weak_mqtt_topic", 0), 0)
            self.assertGreater(value_reasons.get("symbol_blob", 0), 0)
            self.assertGreater(value_reasons.get("non_operational_system_source", 0), 0)
            self.assertGreater(value_reasons.get("not_mqtt_topic", 0), 0)


if __name__ == "__main__":
    unittest.main()
