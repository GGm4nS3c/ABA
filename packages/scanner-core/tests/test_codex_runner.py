from __future__ import annotations

import io
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_core.codex_runner import (
    build_codex_agent_summary_prompt,
    build_codex_intelligence_review_prompt,
    build_codex_intelligence_summary_prompt,
    build_codex_summary_prompt,
    run_codex_intelligence_review,
    run_codex_intelligence_summary,
    run_codex_agent_summary,
    run_codex_summary,
)


REPO_ROOT = str(Path(__file__).resolve().parents[3])


class _FakeProcess:
    def __init__(self, lines: list[str]) -> None:
        self.stdout = io.StringIO("\n".join(lines) + "\n")

    def wait(self) -> int:
        return 0


class CodexRunnerTest(unittest.TestCase):
    def test_build_codex_summary_prompt_includes_analysis_context(self) -> None:
        prompt = build_codex_summary_prompt(
            artifact_type="firmware",
            artifact_path=Path("/tmp/fw.zip"),
            report_path=Path("/tmp/report.json"),
            analysis_path=Path("/tmp/analysis.json"),
            analysis_context="Firmware de STB DIW252 con Amlogic S905X5M, Entel, Android 14",
            config={"codex": {"specialist_agents": {"firmware": "firmware_static_specialist"}}},
        )
        self.assertIn("Contexto declarado por el usuario", prompt)
        self.assertIn("DIW252", prompt)
        self.assertIn("pista operativa blanda", prompt)

    def test_run_codex_summary_collects_agent_messages(self) -> None:
        events: list[tuple[str, str]] = []

        def emit(kind, phase, title, message, tool, severity, payload):
            events.append((kind, message))

        fake_lines = [
            '{"type":"thread.started","thread_id":"thread-123"}',
            '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"Linea 1"}}',
            '{"type":"item.completed","item":{"id":"item_2","type":"agent_message","text":"Linea 2"}}',
        ]
        with patch("scanner_core.codex_runner.subprocess.Popen", return_value=_FakeProcess(fake_lines)):
            result = run_codex_summary(
                artifact_type="apk",
                artifact_path=Path("/tmp/demo.apk"),
                report_path=Path("/tmp/report.json"),
                analysis_path=Path("/tmp/analysis.json"),
                analysis_context="APK Android de pruebas",
                emit_event=emit,
                config={
                    "codex": {
                        "command": "codex",
                        "repo_root": REPO_ROOT,
                        "sandbox": "read-only",
                        "model": "gpt-5.4",
                        "specialist_agents": {"apk": "apk_static_specialist"},
                    }
                },
            )
        self.assertTrue(result["ok"])
        self.assertEqual(result["thread_id"], "thread-123")
        self.assertIn("Linea 1", result["final_text"])
        self.assertIn("Linea 2", result["final_text"])
        self.assertTrue(any(kind == "codex.decision" for kind, _ in events))

    def test_build_codex_agent_summary_prompt_includes_payload_constraints(self) -> None:
        prompt = build_codex_agent_summary_prompt(
            artifact_type="firmware",
            artifact_path=Path("/tmp/fw.zip"),
            summary_payload={
                "artifact_scope": "firmware_with_embedded_app_inventory",
                "identity": {"label": "entel_diw252v"},
                "coverage": {"not_analyzed": ["Se inventariaron APKs embebidas, pero no se ejecutó revisión profunda de APK en esta corrida."]},
            },
            analysis_context="Firmware de STB DIW252 con Amlogic S905X5M, Entel, Android 14",
            config={"codex": {"specialist_agents": {"firmware": "firmware_static_specialist"}}},
        )
        self.assertIn("Payload estructurado", prompt)
        self.assertIn("no inventes hallazgos", prompt.lower())
        self.assertIn("APKs embebidas", prompt)

    def test_run_codex_agent_summary_collects_agent_messages(self) -> None:
        events: list[tuple[str, str]] = []

        def emit(kind, phase, title, message, tool, severity, payload):
            events.append((kind, message))

        fake_lines = [
            '{"type":"thread.started","thread_id":"thread-456"}',
            '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"Parrafo 1"}}',
            '{"type":"item.completed","item":{"id":"item_2","type":"agent_message","text":"Parrafo 2"}}',
        ]
        with patch("scanner_core.codex_runner.subprocess.Popen", return_value=_FakeProcess(fake_lines)):
            result = run_codex_agent_summary(
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                summary_payload={"identity": {"label": "fw-demo"}},
                analysis_context="Firmware Android TV",
                emit_event=emit,
                config={
                    "codex": {
                        "command": "codex",
                        "repo_root": REPO_ROOT,
                        "sandbox": "read-only",
                        "model": "gpt-5.4",
                        "specialist_agents": {"firmware": "firmware_static_specialist"},
                    }
                },
            )
        self.assertTrue(result["ok"])
        self.assertEqual(result["thread_id"], "thread-456")
        self.assertIn("Parrafo 1", result["final_text"])
        self.assertTrue(any(kind == "codex.decision" for kind, _ in events))

    def test_build_codex_intelligence_review_prompt_uses_bucket_specialist(self) -> None:
        prompt = build_codex_intelligence_review_prompt(
            category="domains",
            artifact_type="firmware",
            artifact_path=Path("/tmp/fw.zip"),
            payload={
                "observable_count": 2,
                "observables": [
                    {
                        "kind": "domain",
                        "normalized_value": "api.demo.example",
                        "primary_location": {"path": "/tmp/rootfs/etc/app.conf", "line": 1, "surface": "text_tree"},
                        "additional_locations_count": 1,
                    }
                ],
            },
            analysis_context="Firmware de STB",
            config={"codex": {"intelligence_agents": {"domains": "network_surface_specialist"}}},
        )
        self.assertIn("Spawn network_surface_specialist", prompt)
        self.assertIn("Debes responder SOLO JSON valido", prompt)
        self.assertIn("primary_location", prompt)
        self.assertIn("additional_locations_count", prompt)

    def test_run_codex_intelligence_review_collects_agent_messages(self) -> None:
        fake_lines = [
            '{"type":"thread.started","thread_id":"thread-domains"}',
            '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"{\\"bucket\\":\\"domains\\",\\"reviewed_count\\":1,\\"selected_count\\":0,\\"discarded_count\\":0,\\"summary\\":\\"ok\\",\\"selected\\":[],\\"discarded\\":[],\\"limitations\\":[]}"}}',
        ]
        with patch("scanner_core.codex_runner.subprocess.Popen", return_value=_FakeProcess(fake_lines)):
            result = run_codex_intelligence_review(
                category="domains",
                artifact_type="firmware",
                artifact_path=Path("/tmp/fw.zip"),
                payload={"observable_count": 1, "observables": []},
                analysis_context="Firmware demo",
                config={
                    "codex": {
                        "command": "codex",
                        "repo_root": REPO_ROOT,
                        "sandbox": "read-only",
                        "model": "gpt-5.4",
                        "intelligence_agents": {"domains": "network_surface_specialist"},
                    }
                },
            )
        self.assertTrue(result["ok"])
        self.assertEqual(result["thread_id"], "thread-domains")
        self.assertIn('"bucket":"domains"', result["final_text"])

    def test_build_codex_intelligence_summary_prompt_uses_summary_specialist(self) -> None:
        prompt = build_codex_intelligence_summary_prompt(
            artifact_type="apk",
            artifact_path=Path("/tmp/app.apk"),
            payload={"reviews": {"domains": {"reviewed_count": 1}}},
            analysis_context="APK Android",
            config={"codex": {"intelligence_agents": {"summary": "intelligence_synthesizer_specialist"}}},
        )
        self.assertIn("Spawn intelligence_synthesizer_specialist", prompt)
        self.assertIn("summary_text", prompt)

    def test_run_codex_intelligence_summary_collects_agent_messages(self) -> None:
        fake_lines = [
            '{"type":"thread.started","thread_id":"thread-summary"}',
            '{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"{\\"summary_text\\":\\"ok\\",\\"top_validated\\":[],\\"top_noise\\":[],\\"limitations\\":[]}"}}',
        ]
        with patch("scanner_core.codex_runner.subprocess.Popen", return_value=_FakeProcess(fake_lines)):
            result = run_codex_intelligence_summary(
                artifact_type="apk",
                artifact_path=Path("/tmp/app.apk"),
                payload={"reviews": {}},
                analysis_context="APK demo",
                config={
                    "codex": {
                        "command": "codex",
                        "repo_root": REPO_ROOT,
                        "sandbox": "read-only",
                        "model": "gpt-5.4",
                        "intelligence_agents": {"summary": "intelligence_synthesizer_specialist"},
                    }
                },
            )
        self.assertTrue(result["ok"])
        self.assertEqual(result["thread_id"], "thread-summary")
        self.assertIn('"summary_text":"ok"', result["final_text"])


if __name__ == "__main__":
    unittest.main()
