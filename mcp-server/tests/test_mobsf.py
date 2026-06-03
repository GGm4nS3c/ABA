from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scanner_mcp.mobsf import (
    load_mobsf_config,
    mobsf_healthcheck_data,
    resolve_mobsf_backend,
    run_mobsf_static_analysis,
)


class MobSFConfigTest(unittest.TestCase):
    def test_load_config_and_resolve_external_auto_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "mobsf.local.yaml"
            config_path.write_text(
                "\n".join(
                    [
                        "mode: auto",
                        "external:",
                        "  base_url: http://mobsf.example:8000",
                        "  api_key: api-key-123",
                    ]
                ),
                encoding="utf-8",
            )
            config_status = load_mobsf_config(config_path)
            backend = resolve_mobsf_backend(config_status["config"])
            self.assertTrue(config_status["ok"])
            self.assertEqual(backend["mode"], "external")
            self.assertEqual(backend["base_url"], "http://mobsf.example:8000")
            self.assertTrue(backend["report_poll_enabled"])
            self.assertEqual(backend["report_poll_interval_seconds"], 10)
            self.assertEqual(backend["report_poll_timeout_seconds"], 900)

    def test_healthcheck_reports_missing_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "mobsf.local.yaml"
            config_path.write_text("mode: docker\n", encoding="utf-8")

            def fake_run(command: list[str], *, timeout: int = 300) -> dict:
                if command[:2] == ["docker", "--version"]:
                    return {"command": command, "ok": True, "exit_code": 0, "stdout": "Docker", "stderr": ""}
                if command[:3] == ["docker", "inspect", "--format"]:
                    return {"command": command, "ok": False, "exit_code": 1, "stdout": "", "stderr": "missing"}
                raise AssertionError(command)

            health = mobsf_healthcheck_data(
                config_path=config_path,
                run_command=fake_run,
                request_func=lambda *args, **kwargs: {"ok": False, "status_code": None, "headers": {}, "body": b"", "text": "", "error": "offline"},
                allow_start=False,
            )
            self.assertFalse(health["ok"])
            self.assertIn("api_key_missing", health["errors"])
            self.assertEqual(health["selected_mode"], "docker")


class MobSFAPITest(unittest.TestCase):
    def test_run_mobsf_static_analysis_external_mock(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "mobsf.local.yaml"
            config_path.write_text(
                "\n".join(
                    [
                        "mode: external",
                        "external:",
                        "  base_url: http://mobsf.example:8000",
                        "  api_key: token-123",
                        "analysis:",
                        "  fetch_scorecard: true",
                    ]
                ),
                encoding="utf-8",
            )
            apk = root / "app.apk"
            apk.write_bytes(b"apk")
            run_dir = root / "run"
            run_dir.mkdir()

            def fake_request(method: str, url: str, *, headers=None, body=None, timeout=120):
                if url.endswith("/api_docs"):
                    return {"ok": True, "status_code": 200, "headers": {}, "body": b"ok", "text": "ok"}
                if url.endswith("/api/v1/upload"):
                    return {
                        "ok": True,
                        "status_code": 200,
                        "headers": {},
                        "body": b'{"hash":"abc123","file_name":"app.apk"}',
                        "text": '{"hash":"abc123","file_name":"app.apk"}',
                    }
                if url.endswith("/api/v1/scan"):
                    return {
                        "ok": True,
                        "status_code": 200,
                        "headers": {},
                        "body": b'{"scan":"ok"}',
                        "text": '{"scan":"ok"}',
                    }
                if url.endswith("/api/v1/report_json"):
                    return {
                        "ok": True,
                        "status_code": 200,
                        "headers": {},
                        "body": json.dumps(
                            {
                                "app_name": "Demo",
                                "permissions": [{"title": "Exported activity", "severity": "high", "description": "Unsafe export", "file": "/tmp/AndroidManifest.xml", "line": 12}],
                                "urls": ["https://api.example.com/v1"],
                                "secrets": ["AIza012345678901234567890123456789012"],
                            }
                        ).encode("utf-8"),
                        "text": json.dumps(
                            {
                                "app_name": "Demo",
                                "permissions": [{"title": "Exported activity", "severity": "high", "description": "Unsafe export", "file": "/tmp/AndroidManifest.xml", "line": 12}],
                                "urls": ["https://api.example.com/v1"],
                                "secrets": ["AIza012345678901234567890123456789012"],
                            }
                        ),
                    }
                if url.endswith("/api/v1/scorecard"):
                    return {
                        "ok": True,
                        "status_code": 200,
                        "headers": {},
                        "body": b'{"security_score":75}',
                        "text": '{"security_score":75}',
                    }
                raise AssertionError(url)

            result = run_mobsf_static_analysis(
                apk,
                run_dir,
                config_path=config_path,
                run_command=lambda command, timeout=300: {"command": command, "ok": True, "exit_code": 0, "stdout": "", "stderr": ""},
                request_func=fake_request,
            )
            self.assertTrue(result["ok"])
            self.assertEqual(result["backend"]["mode"], "external")
            self.assertTrue(Path(result["artifacts"]["mobsf_upload"]).exists())
            self.assertTrue(Path(result["artifacts"]["mobsf_report_json"]).exists())
            self.assertEqual(result["raw_results"]["report_poll"]["attempt_count"], 1)

    def test_run_mobsf_static_analysis_polls_report_after_scan_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "mobsf.local.yaml"
            config_path.write_text(
                "\n".join(
                    [
                        "mode: external",
                        "external:",
                        "  base_url: http://mobsf.example:8000",
                        "  api_key: token-123",
                        "analysis:",
                        "  fetch_scorecard: false",
                        "  report_poll_enabled: true",
                        "  report_poll_interval_seconds: 0",
                        "  report_poll_timeout_seconds: 5",
                        "  report_poll_request_timeout_seconds: 1",
                    ]
                ),
                encoding="utf-8",
            )
            apk = root / "app.apk"
            apk.write_bytes(b"apk")
            run_dir = root / "run"
            run_dir.mkdir()
            report_attempts = 0

            def fake_request(method: str, url: str, *, headers=None, body=None, timeout=120):
                nonlocal report_attempts
                if url.endswith("/api_docs"):
                    return {"ok": True, "status_code": 200, "headers": {}, "body": b"ok", "text": "ok"}
                if url.endswith("/api/v1/upload"):
                    return {
                        "ok": True,
                        "status_code": 200,
                        "headers": {},
                        "body": b'{"hash":"abc123","file_name":"app.apk"}',
                        "text": '{"hash":"abc123","file_name":"app.apk"}',
                    }
                if url.endswith("/api/v1/scan"):
                    raise TimeoutError("timed out")
                if url.endswith("/api/v1/report_json"):
                    report_attempts += 1
                    if report_attempts == 1:
                        return {
                            "ok": False,
                            "status_code": 404,
                            "headers": {},
                            "body": b'{"error":"not ready"}',
                            "text": '{"error":"not ready"}',
                        }
                    return {
                        "ok": True,
                        "status_code": 200,
                        "headers": {},
                        "body": b'{"app_name":"Demo","file_name":"app.apk","permissions":{}}',
                        "text": '{"app_name":"Demo","file_name":"app.apk","permissions":{}}',
                    }
                raise AssertionError(url)

            result = run_mobsf_static_analysis(
                apk,
                run_dir,
                config_path=config_path,
                run_command=lambda command, timeout=300: {"command": command, "ok": True, "exit_code": 0, "stdout": "", "stderr": ""},
                request_func=fake_request,
                sleep_func=lambda seconds: None,
            )
            self.assertTrue(result["ok"])
            self.assertEqual(report_attempts, 2)
            self.assertEqual(result["raw_results"]["report_poll"]["attempt_count"], 2)
            self.assertIn("scan_request_failed_or_timed_out", result["warnings"][0])
            self.assertEqual(result["report_json"]["app_name"], "Demo")


if __name__ == "__main__":
    unittest.main()
