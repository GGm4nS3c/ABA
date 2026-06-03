from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scanner_core.orchestrator import _persist_observable_clean_outputs, _persist_observable_prefilter_outputs


class OrchestratorPersistenceTest(unittest.TestCase):
    def test_persist_observable_clean_outputs_writes_selected_entries_only(self) -> None:
        report = {
            "artifacts": {},
            "intelligence_reviews": {
                "domains": {
                    "selected": [
                        {
                            "kind": "domain",
                            "value": "api.demo.example",
                            "normalized_value": "api.demo.example",
                            "verdict": "likely_real",
                            "reasoning_summary": "Dominio first-party con señal operativa.",
                            "operational_relevance": "high",
                            "sensitivity": "public",
                            "false_positive_risk": "low",
                            "recommended_follow_up": "Revisar backend asociado.",
                            "occurrence_count": 3,
                            "tool_detectors": ["secret_scan_text"],
                            "primary_location": {
                                "path": "/tmp/readable/jadx/sources/config.java",
                                "line": 7,
                                "surface": "text_tree",
                                "snippet": {
                                    "text": "BASE_URL = api.demo.example",
                                    "start_line": 7,
                                    "focus_line": 7,
                                },
                            },
                            "additional_locations_count": 2,
                            "raw_path": "/tmp/script-results/observables/raw/domains.jsonl",
                        }
                    ],
                    "discarded": [
                        {
                            "kind": "domain",
                            "value": "docs.example.org",
                            "normalized_value": "docs.example.org",
                        }
                    ],
                },
                "urls": {"selected": [], "discarded": []},
            },
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            persisted_dir = Path(tmpdir)
            clean_paths = _persist_observable_clean_outputs(report, persisted_dir)

            domains_path = Path(clean_paths["domains"])
            urls_path = Path(clean_paths["urls"])
            endpoints_path = Path(clean_paths["endpoints"])

            self.assertTrue(domains_path.exists())
            self.assertTrue(urls_path.exists())
            self.assertTrue(endpoints_path.exists())

            domains_lines = [line for line in domains_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(domains_lines), 1)
            domain_payload = json.loads(domains_lines[0])
            self.assertEqual(domain_payload["value"], "api.demo.example")
            self.assertEqual(domain_payload["additional_locations_count"], 2)
            self.assertIn("primary_location", domain_payload)
            self.assertNotIn("locations", domain_payload)
            self.assertEqual(urls_path.read_text(encoding="utf-8"), "")
            self.assertEqual(endpoints_path.read_text(encoding="utf-8"), "")
            self.assertEqual(
                report["artifacts"]["observable_clean_paths"]["domains"],
                str(domains_path),
            )

    def test_persist_observable_prefilter_outputs_writes_review_and_skipped_files(self) -> None:
        report = {
            "artifacts": {},
            "prefilter_summary": {"profile": "balanced", "buckets": {"domains": {"raw_count": 2}}},
            "ai_budget_metrics": {"profile": "balanced", "buckets": {"domains": {"payload_bytes_total": 512}}},
        }
        prefilter_artifacts = {
            "domains": {
                "review": [
                    {
                        "bucket": "domains",
                        "kind": "domain",
                        "value": "api.demo.example",
                        "normalized_value": "api.demo.example",
                        "prefilter_action": "needs_ai_review",
                    }
                ],
                "skipped": [
                    {
                        "bucket": "domains",
                        "kind": "domain",
                        "value": "androidx.fragment.app",
                        "normalized_value": "androidx.fragment.app",
                        "prefilter_action": "drop_known_noise",
                    }
                ],
            }
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            persisted_dir = Path(tmpdir)
            written = _persist_observable_prefilter_outputs(report, persisted_dir, prefilter_artifacts)

            review_path = Path(written["observable_prefilter_review_paths"]["domains"])
            skipped_path = Path(written["observable_prefilter_skipped_paths"]["domains"])
            summary_path = Path(written["observable_prefilter_summary_path"])

            self.assertTrue(review_path.exists())
            self.assertTrue(skipped_path.exists())
            self.assertTrue(summary_path.exists())
            self.assertIn("api.demo.example", review_path.read_text(encoding="utf-8"))
            self.assertIn("androidx.fragment.app", skipped_path.read_text(encoding="utf-8"))
            self.assertIn("balanced", summary_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
