from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_core.db import get_engine, get_session_factory, init_db, session_scope
from scanner_core.job_store import create_job, create_project
from scanner_core.models import Job
from scanner_core.types import AnalysisOutcome
from scanner_worker.tasks import run_analysis_job


class WorkerTaskTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        os.environ["SCANNER_PLATFORM_DATABASE_URL"] = f"sqlite:///{root / 'worker.db'}"
        os.environ["SCANNER_PLATFORM_STORAGE_ROOT"] = str(root / "storage")
        os.environ["SCANNER_PLATFORM_REDIS_URL"] = "redis://localhost:6379/15"
        get_engine.cache_clear()
        get_session_factory.cache_clear()
        init_db(os.environ["SCANNER_PLATFORM_DATABASE_URL"])
        self.artifact = root / "sample.apk"
        self.artifact.write_bytes(b"binary")
        with session_scope(os.environ["SCANNER_PLATFORM_DATABASE_URL"]) as session:
            project = create_project(session, name="Demo", description="Worker test")
            job = create_job(
                session,
                project=project,
                artifact_name="sample.apk",
                storage_path=f"fs://{self.artifact}",
                artifact_type_hint="apk",
                enable_external_tools=True,
            )
            self.job_id = job.id

    def tearDown(self) -> None:
        os.environ.pop("SCANNER_PLATFORM_DATABASE_URL", None)
        os.environ.pop("SCANNER_PLATFORM_STORAGE_ROOT", None)
        os.environ.pop("SCANNER_PLATFORM_REDIS_URL", None)
        self.tempdir.cleanup()

    def test_run_analysis_job_updates_job(self) -> None:
        result_dir = Path(self.tempdir.name) / "results"
        result_dir.mkdir(parents=True, exist_ok=True)
        report_path = result_dir / "report.json"
        analysis_path = result_dir / "analysis.json"
        report_path.write_text("{}", encoding="utf-8")
        analysis_path.write_text("{}", encoding="utf-8")
        fake_outcome = AnalysisOutcome(
            artifact_type="apk",
            lane_name="apk_static_analysis",
            report={"scan": {"status": "success"}},
            persisted_dir=result_dir,
            report_path=report_path,
            analysis_path=analysis_path,
            codex_session_id="thread-123",
            codex_summary="Resumen",
        )
        def fake_analyze(spec, **kwargs):
            self.assertTrue(spec.enable_external_tools)
            self.assertFalse(spec.enable_intelligence)
            return fake_outcome

        with patch("scanner_worker.tasks.analyze_job", side_effect=fake_analyze):
            run_analysis_job(self.job_id)
        with session_scope(os.environ["SCANNER_PLATFORM_DATABASE_URL"]) as session:
            job = session.get(Job, self.job_id)
            self.assertIsNotNone(job)
            assert job is not None
            self.assertEqual(job.status, "completed")
            self.assertEqual(job.artifact_type, "apk")
            self.assertEqual(job.codex_session_id, "thread-123")
        self.assertTrue((result_dir / "run.log").exists())

    def test_run_analysis_job_auto_creates_embedded_children_for_firmware(self) -> None:
        result_dir = Path(self.tempdir.name) / "firmware-results"
        apk_path = result_dir / "rootfs" / "system" / "priv-app" / "Entel_Launcher" / "Entel_Launcher.apk"
        elf_path = result_dir / "analysis-artifacts" / "embedded-elf" / "00-agent" / "agentd"
        apk_path.parent.mkdir(parents=True, exist_ok=True)
        elf_path.parent.mkdir(parents=True, exist_ok=True)
        apk_path.write_bytes(b"apk-binary")
        elf_path.write_bytes(b"\x7fELFfake")
        report_path = result_dir / "report.json"
        analysis_path = result_dir / "analysis.json"
        report_path.write_text("{}", encoding="utf-8")
        analysis_path.write_text("{}", encoding="utf-8")

        with session_scope(os.environ["SCANNER_PLATFORM_DATABASE_URL"]) as session:
            job = session.get(Job, self.job_id)
            assert job is not None
            job.artifact_name = "entel_diw252v.zip"
            job.artifact_type_hint = "firmware"
            job.auto_analyze_embedded_artifacts = True
            job.enable_external_tools = True

        fake_outcome = AnalysisOutcome(
            artifact_type="firmware",
            lane_name="firmware_static_analysis",
            report={
                "scan": {"status": "success"},
                "embedded_artifact_catalog": [
                    {
                        "kind": "apk",
                        "type_label": "APK",
                        "name": "Entel TV",
                        "relative_path": "rootfs/system/priv-app/Entel_Launcher/Entel_Launcher.apk",
                        "artifact_type": "apk",
                        "artifact_type_hint": "apk",
                        "source_artifact_kind": "embedded_apk",
                        "auto_review_eligible": True,
                    },
                    {
                        "kind": "elf",
                        "type_label": "ELF",
                        "name": "agentd",
                        "relative_path": "analysis-artifacts/embedded-elf/00-agent/agentd",
                        "artifact_type": "elf",
                        "artifact_type_hint": "elf",
                        "source_artifact_kind": "embedded_elf",
                        "auto_review_eligible": True,
                    },
                    {
                        "kind": "apex",
                        "type_label": "APEX",
                        "name": "com.android.runtime.apex",
                        "relative_path": "readable/rootfs/system/apex/com.android.runtime.apex",
                        "artifact_type": "firmware",
                        "artifact_type_hint": "firmware",
                        "source_artifact_kind": "embedded_apex",
                        "auto_review_eligible": False,
                    },
                ],
                "apk_inventory": [
                    {
                        "relative_path": "rootfs/system/priv-app/Entel_Launcher/Entel_Launcher.apk",
                        "name": "Entel_Launcher.apk",
                        "reviewable": True,
                    }
                ],
                "artifacts": {
                    "embedded_elf_reports": [
                        {
                            "sample_path": str(elf_path),
                            "artifacts": {},
                        }
                    ]
                },
            },
            persisted_dir=result_dir,
            report_path=report_path,
            analysis_path=analysis_path,
            codex_session_id="thread-fw",
            codex_summary="Resumen firmware",
        )

        class _Task:
            def __init__(self, task_id: str) -> None:
                self.id = task_id

        created_task_ids: list[str] = []

        def fake_delay(child_job_id: str):
            created_task_ids.append(child_job_id)
            return _Task(f"celery-{child_job_id}")

        with patch("scanner_worker.tasks.analyze_job", return_value=fake_outcome):
            with patch("scanner_worker.tasks.run_analysis_job.delay", side_effect=fake_delay):
                run_analysis_job(self.job_id)

        with session_scope(os.environ["SCANNER_PLATFORM_DATABASE_URL"]) as session:
            jobs = session.query(Job).order_by(Job.created_at.asc()).all()
            self.assertEqual(len(jobs), 3)
            parent = session.get(Job, self.job_id)
            assert parent is not None
            children = [job for job in jobs if job.id != self.job_id]
            self.assertEqual(parent.status, "completed")
            self.assertEqual(len(children), 2)
            self.assertEqual(len(created_task_ids), 2)
            child_kinds = sorted((child.source_artifact_kind, child.artifact_type) for child in children)
            self.assertEqual(
                child_kinds,
                [("embedded_apk", "apk"), ("embedded_elf", "elf")],
            )
            for child in children:
                self.assertEqual(child.source_job_id, self.job_id)
                self.assertTrue(child.storage_path.startswith("fs://"))
                self.assertFalse(child.auto_analyze_embedded_artifacts)
                self.assertTrue(child.enable_external_tools)
                self.assertFalse(child.enable_intelligence)
            apk_child = next(child for child in children if child.source_artifact_kind == "embedded_apk")
            self.assertEqual(apk_child.artifact_name, "Entel TV")
            self.assertTrue(apk_child.storage_path.endswith("/Entel_Launcher.apk"))


if __name__ == "__main__":
    unittest.main()
