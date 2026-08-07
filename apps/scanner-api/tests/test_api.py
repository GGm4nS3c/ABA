from __future__ import annotations

import importlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient


class ScannerAPITest(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        os.environ["SCANNER_PLATFORM_DATABASE_URL"] = f"sqlite:///{root / 'api.db'}"
        os.environ["SCANNER_PLATFORM_STORAGE_ROOT"] = str(root / "storage")

        from scanner_core.db import get_engine, get_session_factory

        get_engine.cache_clear()
        get_session_factory.cache_clear()
        import scanner_api.main as api_main

        self.api_main = importlib.reload(api_main)
        self.api_main.init_db(os.environ["SCANNER_PLATFORM_DATABASE_URL"])
        self.client = TestClient(self.api_main.app)

    def _create_project(self, name: str = "Demo Project", description: str = "Proyecto de prueba") -> dict:
        response = self.client.post("/api/v1/projects", json={"name": name, "description": description})
        self.assertEqual(response.status_code, 200)
        return response.json()["project"]

    def tearDown(self) -> None:
        os.environ.pop("SCANNER_PLATFORM_DATABASE_URL", None)
        os.environ.pop("SCANNER_PLATFORM_STORAGE_ROOT", None)
        self.tempdir.cleanup()

    def test_healthcheck(self) -> None:
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["ok"])

    def test_create_project_and_job_stores_upload(self) -> None:
        project = self._create_project()
        self.api_main.RUNTIME["tools"]["external"]["mobsf"]["enabled"] = True
        with patch.object(self.api_main, "_enqueue_job", return_value="task-123"):
            response = self.client.post(
                f"/api/v1/projects/{project['id']}/jobs",
                data={
                    "analysis_context": "APK Android de pruebas para login y OTP",
                    "auto_analyze_embedded_artifacts": "true",
                },
                files={"artifact": ("demo.apk", b"apk-bytes", "application/octet-stream")},
            )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["job"]
        self.assertEqual(payload["project_id"], project["id"])
        self.assertEqual(payload["project_name"], "Demo Project")
        self.assertEqual(payload["project_description"], "Proyecto de prueba")
        self.assertEqual(payload["analysis_context"], "APK Android de pruebas para login y OTP")
        self.assertTrue(payload["auto_analyze_embedded_artifacts"])
        self.assertTrue(payload["enable_external_tools"])
        self.assertFalse(payload["enable_intelligence"])
        self.assertTrue(payload["storage_path"].startswith("fs://"))
        self.assertEqual(payload["artifact_type"], "apk")
        self.assertEqual(payload["phase"], "classified")

    def test_create_project_job_keeps_legacy_hint_compatibility(self) -> None:
        project = self._create_project()
        with patch.object(self.api_main, "_enqueue_job", return_value="task-123"):
            response = self.client.post(
                f"/api/v1/projects/{project['id']}/jobs",
                data={"artifact_type_hint": "firmware", "enable_intelligence": "false"},
                files={"artifact": ("demo.bin", b"artifact-bytes", "application/octet-stream")},
            )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["job"]
        self.assertEqual(payload["artifact_type"], "firmware")
        self.assertIsNone(payload["analysis_context"])
        self.assertFalse(payload["enable_external_tools"])
        self.assertFalse(payload["enable_intelligence"])

    def test_update_external_tool_setting_persists_platform_toggle(self) -> None:
        response = self.client.put("/api/v1/settings/external-tools/mobsf", json={"enabled": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["tool"]["name"], "mobsf")
        self.assertTrue(response.json()["tool"]["enabled"])

        overview = self.client.get("/api/v1/runtime/overview")
        self.assertEqual(overview.status_code, 200)
        external_tools = overview.json().get("external_tools", [])
        mobsf = next(item for item in external_tools if item["name"] == "mobsf")
        self.assertTrue(mobsf["enabled"])
        self.assertEqual(mobsf["group_key"], "sbom_vulns")
        self.assertTrue(mobsf["capability_tags"])
        self.assertIn("purpose_summary", mobsf)

    def test_runtime_overview_project_listing_and_job_events_and_delete(self) -> None:
        project = self._create_project()
        with patch.object(self.api_main, "_enqueue_job", return_value="task-123"):
            response = self.client.post(
                f"/api/v1/projects/{project['id']}/jobs",
                data={"artifact_type_hint": "firmware"},
                files={"artifact": ("fw.tar.gz", b"firmware-bytes", "application/octet-stream")},
            )
        self.assertEqual(response.status_code, 200)
        job_id = response.json()["job"]["id"]

        projects_response = self.client.get("/api/v1/projects")
        self.assertEqual(projects_response.status_code, 200)
        self.assertEqual(len(projects_response.json()["items"]), 1)

        project_jobs_response = self.client.get(f"/api/v1/projects/{project['id']}/jobs")
        self.assertEqual(project_jobs_response.status_code, 200)
        self.assertEqual(len(project_jobs_response.json()["items"]), 1)

        runtime_response = self.client.get("/api/v1/runtime/overview")
        self.assertEqual(runtime_response.status_code, 200)
        self.assertIn("codex", runtime_response.json())
        self.assertTrue(runtime_response.json().get("tool_groups"))
        self.assertTrue(runtime_response.json().get("tools"))
        self.assertIn("group_key", runtime_response.json()["tools"][0])
        self.assertIn("purpose_summary", runtime_response.json()["tools"][0])

        events_response = self.client.get(f"/api/v1/jobs/{job_id}/events")
        self.assertEqual(events_response.status_code, 200)
        self.assertTrue(events_response.json()["items"])

        from scanner_core.db import session_scope
        from scanner_core.models import Job

        with session_scope() as session:
            job = session.get(Job, job_id)
            assert job is not None
            job.status = "cancelled"
            job.phase = "cancelled"

        delete_response = self.client.delete(f"/api/v1/jobs/{job_id}")
        self.assertEqual(delete_response.status_code, 200)
        self.assertTrue(delete_response.json()["ok"])

    def test_delete_active_job_requests_cancel_and_blocks_delete(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project
        from scanner_core.models import Job

        project = self._create_project(name="Proyecto Activo")
        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="active.apk",
                storage_path="pending://upload",
                artifact_type_hint="apk",
            )
            job.status = "running"
            job.phase = "analysis"
            job.celery_task_id = "celery-active-1"
            job_id = job.id

        with patch.object(self.api_main.celery_app.control, "revoke") as revoke_mock:
            delete_response = self.client.delete(f"/api/v1/jobs/{job_id}")

        self.assertEqual(delete_response.status_code, 409)
        self.assertEqual(delete_response.json()["detail"]["reason"], "job_cancel_required_before_delete")
        revoke_mock.assert_called_once_with(
            "celery-active-1",
            terminate=True,
            signal="SIGTERM",
            reply=True,
            timeout=5,
        )

        with session_scope() as session:
            job = session.get(Job, job_id)
            assert job is not None
            self.assertEqual(job.status, "cancelled")
            self.assertTrue(job.cancel_requested)

        second_delete = self.client.delete(f"/api/v1/jobs/{job_id}")
        self.assertEqual(second_delete.status_code, 200)
        self.assertTrue(second_delete.json()["ok"])

    def test_job_events_tail_returns_last_events_in_chronological_order(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import add_event, create_job, get_project

        project = self._create_project()
        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="demo.apk",
                storage_path="pending://upload",
                artifact_type_hint="apk",
            )
            job_id = job.id
            for index in range(5):
                add_event(
                    session,
                    job_id=job.id,
                    kind="tool.output",
                    phase="apk",
                    title=f"line {index}",
                    message=f"line-{index}",
                    tool="jadx",
                    payload={"stream": "stdout", "line": f"line-{index}"},
                )

        response = self.client.get(f"/api/v1/jobs/{job_id}/events?tail=2")
        self.assertEqual(response.status_code, 200)
        items = response.json()["items"]
        self.assertEqual([item["message"] for item in items], ["line-3", "line-4"])
        self.assertEqual([item["sequence"] for item in items], sorted(item["sequence"] for item in items))

    def test_delete_project_removes_jobs_results_uploads_and_logs(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project
        from scanner_core.models import Job

        project = self._create_project(name="Proyecto Borrable", description="Se eliminara completo")
        platform_root = Path(os.environ["SCANNER_PLATFORM_STORAGE_ROOT"])
        results_root = Path(self.tempdir.name) / "aba-scans"
        project_results_dir = results_root / "Project_Proyecto Borrable"
        firmware_results = project_results_dir / "Firmware_Results" / "firmware-a"
        firmware_results.mkdir(parents=True, exist_ok=True)
        (firmware_results / "report.json").write_text("{}", encoding="utf-8")
        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None

            job = create_job(
                session,
                project=project_row,
                artifact_name="firmware-a.zip",
                storage_path="pending://upload",
                artifact_type_hint="firmware",
            )
            job.storage_path = f"fs://{platform_root / 'uploads' / job.id / 'firmware-a.zip'}"
            job.results_path = str(firmware_results)
            job.celery_task_id = "celery-task-123"
            job.status = "running"
            first_job_id = job.id

            retry_job = create_job(
                session,
                project=project_row,
                artifact_name="firmware-a-retry.zip",
                storage_path="pending://upload",
                artifact_type_hint="firmware",
                retry_of_job_id=job.id,
            )
            retry_job.storage_path = f"fs://{platform_root / 'uploads' / retry_job.id / 'firmware-a-retry.zip'}"
            second_job_id = retry_job.id

        for job_id, relative_name in (
            (first_job_id, "firmware-a.zip"),
            (second_job_id, "firmware-a-retry.zip"),
        ):
            upload_dir = platform_root / "uploads" / job_id
            upload_dir.mkdir(parents=True, exist_ok=True)
            (upload_dir / relative_name).write_bytes(b"artifact-bytes")
            log_dir = platform_root / "job-logs" / job_id
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "run.log").write_text("log-data", encoding="utf-8")

        project_dir_patch = lambda name: results_root / f"Project_{name}"
        with patch.object(self.api_main, "_project_results_dir", side_effect=project_dir_patch):
            with patch.object(self.api_main.celery_app.control, "revoke") as revoke_mock:
                delete_response = self.client.delete(f"/api/v1/projects/{project['id']}")

        self.assertEqual(delete_response.status_code, 409)
        self.assertEqual(delete_response.json()["detail"]["reason"], "project_has_active_jobs")
        revoke_mock.assert_called_once_with(
            "celery-task-123",
            terminate=True,
            signal="SIGTERM",
            reply=True,
            timeout=5,
        )

        with patch.object(self.api_main, "_project_results_dir", side_effect=project_dir_patch):
            delete_response = self.client.delete(f"/api/v1/projects/{project['id']}")

        self.assertEqual(delete_response.status_code, 200)
        payload = delete_response.json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["deleted_project_id"], project["id"])
        self.assertEqual(payload["deleted_jobs"], 2)

        projects_response = self.client.get("/api/v1/projects")
        self.assertEqual(projects_response.status_code, 200)
        self.assertEqual(projects_response.json()["items"], [])

        jobs_response = self.client.get("/api/v1/jobs")
        self.assertEqual(jobs_response.status_code, 200)
        self.assertEqual(jobs_response.json()["items"], [])

        self.assertFalse(project_results_dir.exists())
        self.assertFalse((platform_root / "uploads" / first_job_id).exists())
        self.assertFalse((platform_root / "uploads" / second_job_id).exists())
        self.assertFalse((platform_root / "job-logs" / first_job_id).exists())
        self.assertFalse((platform_root / "job-logs" / second_job_id).exists())

    def test_failed_job_results_fallbacks_to_run_log_and_synthesized_payloads(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import add_event, create_job, get_project
        from scanner_core.models import Job

        project = self._create_project(name="Failed Project", description="Proyecto con job fallido")
        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="entel_diw252v.zip",
                storage_path="fs:///tmp/entel_diw252v.zip",
                artifact_type_hint="firmware",
            )
            job.status = "failed"
            job.phase = "failed"
            job.artifact_type = "firmware"
            job.codex_summary = "- Se identifico un OTA Android A/B.\n- No hubo report.json persistido.\n- Revisar run.log para la ultima fase."
            add_event(
                session,
                job_id=job.id,
                kind="job.completed",
                phase="completed",
                title="Job completado",
                message="Estado final del lane: error",
                payload={"report_path": None},
            )
            job_id = job.id

        log_dir = Path(os.environ["SCANNER_PLATFORM_STORAGE_ROOT"]) / "job-logs" / job_id
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "run.log").write_text("payload-dumper-go finalizado: exit_code=0\n", encoding="utf-8")

        report_response = self.client.get(f"/api/v1/jobs/{job_id}/report")
        self.assertEqual(report_response.status_code, 200)
        report_payload = report_response.json()
        self.assertEqual(report_payload["scan"]["status"], "error")
        self.assertTrue(report_payload["artifacts"]["run_log_path"].endswith("run.log"))

        analysis_response = self.client.get(f"/api/v1/jobs/{job_id}/analysis")
        self.assertEqual(analysis_response.status_code, 200)
        analysis_payload = analysis_response.json()
        self.assertEqual(analysis_payload["failure_context"]["status"], "failed")
        self.assertTrue(analysis_payload["highlights"])
        self.assertIn("agent_summary_card", analysis_payload)
        self.assertTrue(analysis_payload["agent_summary_card"]["narrative"])

        artifacts_response = self.client.get(f"/api/v1/jobs/{job_id}/artifacts")
        self.assertEqual(artifacts_response.status_code, 200)
        self.assertEqual(len(artifacts_response.json()["items"]), 1)
        self.assertEqual(artifacts_response.json()["items"][0]["relative_path"], "run.log")

        artifact_content_response = self.client.get(f"/api/v1/jobs/{job_id}/artifacts/content?path=run.log")
        self.assertEqual(artifact_content_response.status_code, 200)
        self.assertIn("payload-dumper-go", artifact_content_response.json()["content"])

    def test_large_result_payloads_are_compact_by_default(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Compact Project", description="Proyecto con payload grande")
        results_dir = Path(self.tempdir.name) / "results" / "compact-run"
        results_dir.mkdir(parents=True, exist_ok=True)
        report_path = results_dir / "report.json"
        analysis_path = results_dir / "analysis.json"
        selected_domains = [
            {
                "kind": "domain",
                "value": f"api{index}.example.test",
                "normalized_value": f"api{index}.example.test",
                "verdict": "likely_real",
                "reasoning_summary": "Dominio con señal operativa.",
                "operational_relevance": "medium",
                "sensitivity": "public",
                "false_positive_risk": "low",
                "recommended_follow_up": "Revisar backend asociado.",
                "locations": [{"path": "/tmp/readable/apktool/AndroidManifest.xml", "line": index + 1}],
            }
            for index in range(250)
        ]
        report_path.write_text(
            json.dumps(
                {
                    "artifact": {"type": "apk", "artifact_name": "demo.apk"},
                    "scan": {"status": "success"},
                    "analysis": {"observable_inventory": {"domains": ["demo.example"]}},
                    "file_inventory": [{"relative_path": f"file-{index}.txt"} for index in range(5)],
                    "readable_material_registry": [{"relative_path": "apktool/res/values/strings.xml"}],
                    "observable_inventory": {"domains": [{"normalized_value": "api.example.test"}]},
                    "observable_summary": {"domains_count": 250, "total_observables": 250},
                    "findings": {"domains": []},
                    "intelligence_reviews": {
                        "domains": {
                            "bucket": "domains",
                            "reviewed_count": 250,
                            "selected_count": 250,
                            "discarded_count": 0,
                            "selected": selected_domains,
                            "discarded": [],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        analysis_path.write_text(
            json.dumps(
                {
                    "overview": {"artifact_type": "apk"},
                    "readable_material_registry": [{"relative_path": "apktool/res/values/strings.xml"}],
                    "observable_inventory": {"domains": [{"normalized_value": "api.example.test"}]},
                    "observable_summary": {"domains_count": 250, "total_observables": 250},
                    "intelligence_reviews": {
                        "domains": {
                            "bucket": "domains",
                            "reviewed_count": 250,
                            "selected_count": 250,
                            "discarded_count": 0,
                            "selected": selected_domains,
                            "discarded": [],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="demo.apk",
                storage_path="fs:///tmp/demo.apk",
                artifact_type_hint="apk",
            )
            job.results_path = str(results_dir)
            job.final_report_path = str(report_path)
            job.final_analysis_path = str(analysis_path)
            job_id = job.id

        compact_report = self.client.get(f"/api/v1/jobs/{job_id}/report").json()
        self.assertTrue(compact_report["compact_view"]["enabled"])
        self.assertNotIn("analysis", compact_report)
        self.assertNotIn("file_inventory", compact_report)
        self.assertEqual(compact_report["intelligence_reviews"]["domains"]["selected_count"], 250)
        self.assertEqual(len(compact_report["intelligence_reviews"]["domains"]["selected"]), 200)
        self.assertEqual(compact_report["intelligence_reviews"]["domains"]["discarded_count"], 0)

        full_report = self.client.get(f"/api/v1/jobs/{job_id}/report?compact=false").json()
        self.assertIn("analysis", full_report)
        self.assertIn("file_inventory", full_report)

        compact_analysis = self.client.get(f"/api/v1/jobs/{job_id}/analysis").json()
        self.assertTrue(compact_analysis["compact_view"]["enabled"])
        self.assertNotIn("observable_inventory", compact_analysis)
        self.assertNotIn("readable_material_registry", compact_analysis)

        full_analysis = self.client.get(f"/api/v1/jobs/{job_id}/analysis?compact=false").json()
        self.assertIn("observable_inventory", full_analysis)
        self.assertIn("readable_material_registry", full_analysis)

    def test_artifact_tree_is_limited_for_large_results(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Large Tree Project", description="Proyecto con muchos archivos")
        results_dir = Path(self.tempdir.name) / "results" / "large-tree"
        results_dir.mkdir(parents=True, exist_ok=True)
        for index in range(3):
            (results_dir / f"file-{index}.txt").write_text("demo", encoding="utf-8")

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="firmware.zip",
                storage_path="fs:///tmp/firmware.zip",
                artifact_type_hint="firmware",
            )
            job.results_path = str(results_dir)
            job_id = job.id

        self.api_main.ARTIFACT_TREE_LIMIT = 2
        response = self.client.get(f"/api/v1/jobs/{job_id}/artifacts")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit"], 2)
        self.assertEqual(len(payload["items"]), 2)

    def test_artifact_search_matches_filename_and_content(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Search Project", description="Proyecto para buscar artefactos")
        results_dir = Path(self.tempdir.name) / "results" / "search-run"
        key_path = results_dir / "readable" / "rootfs" / "system" / "etc" / "certs" / "sota" / "mqtt_client_ca.key"
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(
            "-----BEGIN RSA PRIVATE KEY-----\nlinea-clave\n-----END RSA PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        note_path = results_dir / "analysis.md"
        note_path.write_text("Resumen sin coincidencias relevantes\n", encoding="utf-8")

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="firmware.zip",
                storage_path="fs:///tmp/firmware.zip",
                artifact_type_hint="firmware",
            )
            job.results_path = str(results_dir)
            job_id = job.id

        filename_response = self.client.get(f"/api/v1/jobs/{job_id}/artifacts/search?q=mqtt_client_ca.key")
        self.assertEqual(filename_response.status_code, 200)
        filename_items = filename_response.json()["items"]
        self.assertEqual(len(filename_items), 1)
        self.assertEqual(
            filename_items[0]["relative_path"],
            "readable/rootfs/system/etc/certs/sota/mqtt_client_ca.key",
        )
        self.assertIn("filename", filename_items[0]["match_types"])

        content_response = self.client.get(f"/api/v1/jobs/{job_id}/artifacts/search?q=BEGIN%20RSA%20PRIVATE%20KEY")
        self.assertEqual(content_response.status_code, 200)
        content_items = content_response.json()["items"]
        self.assertEqual(len(content_items), 1)
        self.assertEqual(
            content_items[0]["relative_path"],
            "readable/rootfs/system/etc/certs/sota/mqtt_client_ca.key",
        )
        self.assertIn("content", content_items[0]["match_types"])
        self.assertIn("BEGIN RSA PRIVATE KEY", content_items[0]["content_snippet"])

    def test_observable_bucket_reads_paginated_jsonl(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Observable Project", description="Proyecto con observables")
        results_dir = Path(self.tempdir.name) / "results" / "observable-run"
        raw_dir = results_dir / "script-results" / "observables" / "raw"
        pre_ai_dir = results_dir / "script-results" / "observables" / "pre-ai"
        raw_dir.mkdir(parents=True, exist_ok=True)
        pre_ai_dir.mkdir(parents=True, exist_ok=True)
        domains_raw = raw_dir / "domains.jsonl"
        domains_cleaned = raw_dir / "domains_cleaned.jsonl"
        domains_review = pre_ai_dir / "domains.review.jsonl"
        domains_skipped = pre_ai_dir / "domains.skipped.jsonl"
        domains_raw.write_text(
            "\n".join(json.dumps({"kind": "domain", "normalized_value": f"raw{index}.example.test"}) for index in range(3)) + "\n",
            encoding="utf-8",
        )
        long_minified_line = "a" * 500 + "clean0.example.test" + "b" * 500
        domains_cleaned.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "kind": "domain",
                            "normalized_value": "clean0.example.test",
                            "snippet": {"text": long_minified_line, "start_line": 1, "focus_line": 1},
                            "evidence_snippet": long_minified_line,
                        }
                    ),
                    json.dumps({"kind": "domain", "normalized_value": "clean1.example.test"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        domains_review.write_text(json.dumps({"kind": "domain", "normalized_value": "review.example.test"}) + "\n", encoding="utf-8")
        domains_skipped.write_text(json.dumps({"kind": "domain", "normalized_value": "skip.example.test"}) + "\n", encoding="utf-8")
        report_path = results_dir / "report.json"
        analysis_path = results_dir / "analysis.json"
        payload = {
            "artifacts": {
                "observable_raw_paths": {"domains": str(domains_raw)},
                "observable_cleaned_paths": {"domains": str(domains_cleaned)},
                "observable_prefilter_review_paths": {"domains": str(domains_review)},
                "observable_prefilter_skipped_paths": {"domains": str(domains_skipped)},
            },
            "intelligence_reviews": {
                "domains": {
                    "selected": [{"kind": "domain", "normalized_value": "ai.example.test"}],
                    "discarded": [{"kind": "domain", "normalized_value": "noise.example.test"}],
                }
            },
        }
        report_path.write_text(json.dumps(payload), encoding="utf-8")
        analysis_path.write_text(json.dumps(payload), encoding="utf-8")

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="demo.apk",
                storage_path="fs:///tmp/demo.apk",
                artifact_type_hint="apk",
            )
            job.results_path = str(results_dir)
            job.final_report_path = str(report_path)
            job.final_analysis_path = str(analysis_path)
            job_id = job.id

        cleaned_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=cleaned&limit=1&offset=1")
        self.assertEqual(cleaned_response.status_code, 200)
        cleaned_payload = cleaned_response.json()
        self.assertEqual(cleaned_payload["total"], 2)
        self.assertEqual(cleaned_payload["offset"], 1)
        self.assertEqual(cleaned_payload["items"][0]["normalized_value"], "clean1.example.test")
        self.assertEqual(cleaned_payload["relative_path"], "script-results/observables/raw/domains_cleaned.jsonl")

        focused_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=cleaned&limit=1&offset=0")
        self.assertEqual(focused_response.status_code, 200)
        focused_item = focused_response.json()["items"][0]
        self.assertLess(len(focused_item["snippet"]["text"]), 500)
        self.assertIn("clean0.example.test", focused_item["snippet"]["text"])
        self.assertTrue(focused_item["snippet"]["truncated"])
        self.assertLess(len(focused_item["evidence_snippet"]), 500)

        selected_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=ai_selected")
        self.assertEqual(selected_response.status_code, 200)
        self.assertEqual(selected_response.json()["items"][0]["normalized_value"], "ai.example.test")

        skipped_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=skipped")
        self.assertEqual(skipped_response.status_code, 200)
        self.assertEqual(skipped_response.json()["items"][0]["normalized_value"], "skip.example.test")

    def test_observable_bucket_validates_bucket_and_result_paths(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Unsafe Observable Project", description="")
        results_dir = Path(self.tempdir.name) / "results" / "unsafe-observable-run"
        results_dir.mkdir(parents=True, exist_ok=True)
        report_path = results_dir / "report.json"
        report_path.write_text(
            json.dumps({"artifacts": {"observable_raw_paths": {"domains": "/tmp/outside-domains.jsonl"}}}),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="demo.apk",
                storage_path="fs:///tmp/demo.apk",
                artifact_type_hint="apk",
            )
            job.results_path = str(results_dir)
            job.final_report_path = str(report_path)
            job_id = job.id

        invalid_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/unknown")
        self.assertEqual(invalid_response.status_code, 400)

        outside_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=raw")
        self.assertEqual(outside_response.status_code, 400)

    def test_presentation_filters_hide_configured_observables_without_rewriting_raw(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Filtered Observable Project", description="")
        results_dir = Path(self.tempdir.name) / "results" / "filtered-observable-run"
        raw_dir = results_dir / "script-results" / "observables" / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        domains_raw = raw_dir / "domains.jsonl"
        domains_cleaned = raw_dir / "domains_cleaned.jsonl"
        noisy = {"kind": "domain", "normalized_value": "github.com", "raw_value": "github.com"}
        useful = {"kind": "domain", "normalized_value": "api.customer-backend.internal", "raw_value": "api.customer-backend.internal"}
        domains_raw.write_text("\n".join(json.dumps(item) for item in [noisy, useful]) + "\n", encoding="utf-8")
        domains_cleaned.write_text("\n".join(json.dumps(item) for item in [noisy, useful]) + "\n", encoding="utf-8")
        report_path = results_dir / "report.json"
        payload = {
            "findings": {"domains": [noisy, useful]},
            "observable_summary": {"domains_count": 2, "total_observables": 2},
            "artifacts": {
                "observable_raw_paths": {"domains": str(domains_raw)},
                "observable_cleaned_paths": {"domains": str(domains_cleaned)},
            },
        }
        report_path.write_text(json.dumps(payload), encoding="utf-8")

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="demo.apk",
                storage_path="fs:///tmp/demo.apk",
                artifact_type_hint="apk",
            )
            job.results_path = str(results_dir)
            job.final_report_path = str(report_path)
            job_id = job.id

        raw_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=raw&presentation_filters=true")
        self.assertEqual(raw_response.status_code, 200)
        self.assertEqual(raw_response.json()["total"], 2)

        cleaned_response = self.client.get(f"/api/v1/jobs/{job_id}/observables/domains?view=cleaned&presentation_filters=true")
        self.assertEqual(cleaned_response.status_code, 200)
        cleaned_payload = cleaned_response.json()
        self.assertEqual(cleaned_payload["total"], 1)
        self.assertEqual(cleaned_payload["items"][0]["normalized_value"], "api.customer-backend.internal")

        report_response = self.client.get(f"/api/v1/jobs/{job_id}/report?compact=false&presentation_filters=true")
        self.assertEqual(report_response.status_code, 200)
        report_payload = report_response.json()
        self.assertEqual(report_payload["observable_summary"]["domains_count"], 1)
        self.assertEqual([item["normalized_value"] for item in report_payload["findings"]["domains"]], ["api.customer-backend.internal"])
        self.assertTrue(report_payload["presentation_filters"]["enabled"])

    def test_create_embedded_apk_review_child_job(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Firmware Project", description="Proyecto firmware")
        firmware_results = Path(self.tempdir.name) / "results" / "firmware-run"
        apk_relative_path = "readable/rootfs/system/priv-app/EntelTV/EntelTV.apk"
        apk_path = firmware_results / apk_relative_path
        apk_path.parent.mkdir(parents=True, exist_ok=True)
        apk_path.write_bytes(b"apk-binary")
        (firmware_results / "report.json").write_text(
            json.dumps(
                {
                    "apk_inventory": [
                        {
                            "relative_path": apk_relative_path,
                            "name": "Entel TV",
                            "package_name": "cl.entel.tv",
                            "reviewable": True,
                            "excluded_from_review": False,
                            "classification": "custom_or_oem",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="entel_diw252v.zip",
                storage_path="fs:///tmp/entel_diw252v.zip",
                artifact_type_hint="firmware",
            )
            job.artifact_type = "firmware"
            job.results_path = str(firmware_results)
            job.final_report_path = str(firmware_results / "report.json")
            source_job_id = job.id

        with patch.object(self.api_main, "_enqueue_job", return_value="task-child"):
            response = self.client.post(
                f"/api/v1/jobs/{source_job_id}/firmware-apks/review",
                json={"apk_relative_path": apk_relative_path, "enable_intelligence": True},
            )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["job"]
        self.assertEqual(payload["artifact_name"], "Entel TV")
        self.assertEqual(payload["artifact_type_hint"], "apk")
        self.assertEqual(payload["project_id"], project["id"])
        self.assertEqual(payload["source_job_id"], source_job_id)
        self.assertEqual(payload["source_artifact_path"], apk_relative_path)
        self.assertEqual(payload["source_artifact_kind"], "embedded_apk")
        self.assertTrue(payload["enable_intelligence"])
        self.assertTrue(payload["storage_path"].startswith("fs://"))
        self.assertTrue(payload["storage_path"].endswith("/EntelTV.apk"))

    def test_create_embedded_apk_review_rejects_excluded_apk(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Excluded APK Project", description="")
        firmware_results = Path(self.tempdir.name) / "results" / "firmware-run"
        apk_relative_path = "readable/rootfs/system/app/Settings/Settings.apk"
        apk_path = firmware_results / apk_relative_path
        apk_path.parent.mkdir(parents=True, exist_ok=True)
        apk_path.write_bytes(b"apk-binary")
        (firmware_results / "report.json").write_text(
            json.dumps(
                {
                    "apk_inventory": [
                        {
                            "relative_path": apk_relative_path,
                            "name": "Settings",
                            "package_name": "com.android.settings",
                            "reviewable": False,
                            "excluded_from_review": True,
                            "classification": "aosp_core",
                            "exclusion_reason": "APK base de Android/AOSP.",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="ota.zip",
                storage_path="fs:///tmp/ota.zip",
                artifact_type_hint="firmware",
            )
            job.artifact_type = "firmware"
            job.results_path = str(firmware_results)
            job.final_report_path = str(firmware_results / "report.json")
            source_job_id = job.id

        response = self.client.post(
            f"/api/v1/jobs/{source_job_id}/firmware-apks/review",
            json={"apk_relative_path": apk_relative_path},
        )
        self.assertEqual(response.status_code, 400)
        detail = response.json()["detail"]
        self.assertEqual(detail["code"], "embedded_apk_not_reviewable")

    def test_create_embedded_apk_review_rejects_outside_results_path(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Outside Path Project", description="")
        firmware_results = Path(self.tempdir.name) / "results" / "firmware-run"
        firmware_results.mkdir(parents=True, exist_ok=True)
        (firmware_results / "report.json").write_text(
            json.dumps(
                {
                    "apk_inventory": [
                        {
                            "relative_path": "../../etc/passwd",
                            "name": "passwd.apk",
                            "package_name": "cl.entel.tv",
                            "reviewable": True,
                            "excluded_from_review": False,
                            "classification": "custom_or_oem",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="ota.zip",
                storage_path="fs:///tmp/ota.zip",
                artifact_type_hint="firmware",
            )
            job.artifact_type = "firmware"
            job.results_path = str(firmware_results)
            job.final_report_path = str(firmware_results / "report.json")
            source_job_id = job.id

        response = self.client.post(
            f"/api/v1/jobs/{source_job_id}/firmware-apks/review",
            json={"apk_relative_path": "../../etc/passwd"},
        )
        self.assertEqual(response.status_code, 400)

    def test_create_embedded_artifact_review_child_job_for_elf(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Embedded Catalog Project", description="Proyecto firmware")
        firmware_results = Path(self.tempdir.name) / "results" / "firmware-catalog"
        elf_relative_path = "readable/rootfs/bin/agentd"
        elf_path = firmware_results / elf_relative_path
        elf_path.parent.mkdir(parents=True, exist_ok=True)
        elf_path.write_bytes(b"\x7fELFfake")
        (firmware_results / "report.json").write_text(
            json.dumps(
                {
                    "embedded_artifact_catalog": [
                        {
                            "kind": "elf",
                            "type_label": "ELF",
                            "name": "agentd",
                            "relative_path": elf_relative_path,
                            "artifact_type": "elf",
                            "artifact_type_hint": "elf",
                            "source_artifact_kind": "embedded_elf",
                            "manual_review_available": True,
                            "auto_review_eligible": True,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="router.bin",
                storage_path="fs:///tmp/router.bin",
                artifact_type_hint="firmware",
            )
            job.artifact_type = "firmware"
            job.results_path = str(firmware_results)
            job.final_report_path = str(firmware_results / "report.json")
            source_job_id = job.id

        with patch.object(self.api_main, "_enqueue_job", return_value="task-child"):
            response = self.client.post(
                f"/api/v1/jobs/{source_job_id}/firmware-artifacts/review",
                json={"relative_path": elf_relative_path, "enable_intelligence": True},
            )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["job"]
        self.assertEqual(payload["artifact_type_hint"], "elf")
        self.assertEqual(payload["source_job_id"], source_job_id)
        self.assertEqual(payload["source_artifact_kind"], "embedded_elf")
        self.assertEqual(payload["source_artifact_path"], elf_relative_path)
        self.assertTrue(payload["enable_intelligence"])
        self.assertTrue(payload["storage_path"].startswith("fs://"))

    def test_create_embedded_artifact_review_allows_manual_apk_even_if_not_auto_eligible(self) -> None:
        from scanner_core.db import session_scope
        from scanner_core.job_store import create_job, get_project

        project = self._create_project(name="Embedded Manual APK Project", description="")
        firmware_results = Path(self.tempdir.name) / "results" / "firmware-manual-apk"
        apk_relative_path = "readable/rootfs/system/app/Settings/Settings.apk"
        apk_path = firmware_results / apk_relative_path
        apk_path.parent.mkdir(parents=True, exist_ok=True)
        apk_path.write_bytes(b"apk-binary")
        (firmware_results / "report.json").write_text(
            json.dumps(
                {
                    "embedded_artifact_catalog": [
                        {
                            "kind": "apk",
                            "type_label": "APK",
                            "name": "Settings",
                            "relative_path": apk_relative_path,
                            "artifact_type": "apk",
                            "artifact_type_hint": "apk",
                            "source_artifact_kind": "embedded_apk",
                            "manual_review_available": True,
                            "auto_review_eligible": False,
                            "auto_review_reason": "No entra al autoanálisis por política.",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with session_scope() as session:
            project_row = get_project(session, project["id"])
            assert project_row is not None
            job = create_job(
                session,
                project=project_row,
                artifact_name="ota.zip",
                storage_path="fs:///tmp/ota.zip",
                artifact_type_hint="firmware",
            )
            job.artifact_type = "firmware"
            job.results_path = str(firmware_results)
            job.final_report_path = str(firmware_results / "report.json")
            source_job_id = job.id

        with patch.object(self.api_main, "_enqueue_job", return_value="task-child"):
            response = self.client.post(
                f"/api/v1/jobs/{source_job_id}/firmware-artifacts/review",
                json={"relative_path": apk_relative_path},
            )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["job"]
        self.assertEqual(payload["artifact_name"], "Settings")
        self.assertEqual(payload["artifact_type_hint"], "apk")
        self.assertEqual(payload["source_artifact_kind"], "embedded_apk")
        self.assertFalse(payload["enable_intelligence"])
        self.assertTrue(payload["storage_path"].endswith("/Settings.apk"))


if __name__ == "__main__":
    unittest.main()
