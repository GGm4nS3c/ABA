from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_mcp import docker_server


class DockerServerClientTest(unittest.TestCase):
    def test_request_reports_unreachable_api(self) -> None:
        with patch("scanner_mcp.docker_server.urllib.request.urlopen", side_effect=OSError("offline")):
            response = docker_server._request("GET", "/api/v1/health")
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "docker_api_unreachable")

    def test_upload_scan_requires_project_name_or_project_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            artifact = Path(tmpdir) / "app.apk"
            artifact.write_bytes(b"apk")
            response = docker_server._upload_scan(artifact_path=str(artifact))
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "project_name_or_project_id_required")

    def test_upload_scan_posts_multipart_to_legacy_project_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            artifact = Path(tmpdir) / "app.apk"
            artifact.write_bytes(b"apk")
            captured: dict = {}

            def fake_request(method: str, path: str, **kwargs):
                captured["method"] = method
                captured["path"] = path
                captured["headers"] = kwargs.get("headers")
                captured["body"] = kwargs.get("body")
                return {"ok": True, "json": {"job": {"id": "job-1"}}}

            with patch("scanner_mcp.docker_server._request", side_effect=fake_request):
                response = docker_server._upload_scan(
                    artifact_path=str(artifact),
                    project_name="Demo",
                    artifact_type_hint="apk",
                    analysis_context="context",
                    enable_external_tools=True,
                    enable_intelligence=False,
                )

        self.assertTrue(response["ok"])
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["path"], "/api/v1/jobs")
        self.assertIn("multipart/form-data", captured["headers"]["Content-Type"])
        body = captured["body"]
        self.assertIn(b'name="project_name"', body)
        self.assertIn(b"Demo", body)
        self.assertIn(b'name="enable_external_tools"', body)
        self.assertIn(b"true", body)
        self.assertIn(b'filename="app.apk"', body)

    def test_upload_scan_posts_to_project_id_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            artifact = Path(tmpdir) / "fw.zip"
            artifact.write_bytes(b"zip")
            captured: dict = {}

            def fake_request(method: str, path: str, **kwargs):
                captured["path"] = path
                return {"ok": True, "json": {"job": {"id": "job-2"}}}

            with patch("scanner_mcp.docker_server._request", side_effect=fake_request):
                docker_server._upload_scan(
                    artifact_path=str(artifact),
                    project_id="project-1",
                    artifact_type_hint="firmware",
                )

        self.assertEqual(captured["path"], "/api/v1/projects/project-1/jobs")


if __name__ == "__main__":
    unittest.main()
