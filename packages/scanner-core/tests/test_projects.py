from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from sqlalchemy import text

from scanner_core.db import get_engine, get_session_factory, init_db, session_scope
from scanner_core.models import Job, Project


class ProjectMigrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        self.database_url = f"sqlite:///{root / 'projects.db'}"
        os.environ["SCANNER_PLATFORM_DATABASE_URL"] = self.database_url
        get_engine.cache_clear()
        get_session_factory.cache_clear()

    def tearDown(self) -> None:
        os.environ.pop("SCANNER_PLATFORM_DATABASE_URL", None)
        self.tempdir.cleanup()

    def test_init_db_backfills_projects_for_legacy_jobs(self) -> None:
        engine = get_engine(self.database_url)
        with engine.begin() as connection:
            connection.execute(
                text(
                    """
                    CREATE TABLE jobs (
                      id TEXT PRIMARY KEY,
                      project_name TEXT NOT NULL,
                      artifact_name TEXT NOT NULL,
                      artifact_type_hint TEXT,
                      artifact_type TEXT,
                      status TEXT NOT NULL,
                      phase TEXT NOT NULL,
                      storage_path TEXT NOT NULL,
                      results_path TEXT,
                      final_report_path TEXT,
                      final_analysis_path TEXT,
                      codex_session_id TEXT,
                      codex_summary TEXT,
                      error_message TEXT,
                      celery_task_id TEXT,
                      cancel_requested BOOLEAN NOT NULL DEFAULT 0,
                      created_at TEXT,
                      started_at TEXT,
                      finished_at TEXT,
                      retry_of_job_id TEXT
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO jobs (
                      id, project_name, artifact_name, status, phase, storage_path, cancel_requested, created_at
                    ) VALUES (
                      'job-1', 'Legacy Demo', 'sample.apk', 'queued', 'queued', 'fs:///tmp/sample.apk', 0, '2026-03-30T00:00:00+00:00'
                    )
                    """
                )
            )

        init_db(self.database_url)

        with session_scope(self.database_url) as session:
            project = session.query(Project).filter(Project.name == "Legacy Demo").one_or_none()
            self.assertIsNotNone(project)
            job = session.get(Job, "job-1")
            self.assertIsNotNone(job)
            assert project is not None
            assert job is not None
            self.assertEqual(job.project_id, project.id)
            self.assertEqual(job.project_name, "Legacy Demo")
            self.assertFalse(job.enable_intelligence)


if __name__ == "__main__":
    unittest.main()
