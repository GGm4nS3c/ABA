from __future__ import annotations

from contextlib import contextmanager
from functools import lru_cache
from typing import Iterator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

from scanner_core.settings import load_platform_config

Base = declarative_base()


def _database_url() -> str:
    return str(load_platform_config()["config"]["database_url"])


@lru_cache(maxsize=4)
def get_engine(database_url: str | None = None):
    url = database_url or _database_url()
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, future=True, pool_pre_ping=True, connect_args=connect_args)


@lru_cache(maxsize=4)
def get_session_factory(database_url: str | None = None):
    return sessionmaker(bind=get_engine(database_url), autoflush=False, autocommit=False, future=True)


def init_db(database_url: str | None = None) -> None:
    from scanner_core import models
    from scanner_core.models import Job, Project

    engine = get_engine(database_url)
    Base.metadata.create_all(bind=engine)
    _migrate_schema(engine)

    factory = get_session_factory(database_url)
    session = factory()
    try:
        legacy_jobs = session.query(Job).filter(Job.project_id.is_(None)).order_by(Job.created_at.asc()).all()
        if not legacy_jobs:
            session.commit()
            return

        existing_projects = {
            project.name: project for project in session.query(Project).order_by(Project.created_at.asc()).all()
        }
        for job in legacy_jobs:
            normalized_name = (job.project_name or "").strip() or "Legacy Project"
            if job.project_name != normalized_name:
                job.project_name = normalized_name
            project = existing_projects.get(normalized_name)
            if project is None:
                project = Project(name=normalized_name, description="")
                session.add(project)
                session.flush()
                existing_projects[normalized_name] = project
            job.project_id = project.id
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _migrate_schema(engine) -> None:
    inspector = inspect(engine)
    if "jobs" not in inspector.get_table_names():
        return

    job_columns = {column["name"] for column in inspector.get_columns("jobs")}
    statements: list[str] = []
    if "project_id" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN project_id TEXT")
    if "analysis_context" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN analysis_context TEXT")
    if "auto_analyze_embedded_artifacts" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN auto_analyze_embedded_artifacts BOOLEAN NOT NULL DEFAULT 0")
    if "enable_external_tools" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN enable_external_tools BOOLEAN NOT NULL DEFAULT 0")
    if "enable_intelligence" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN enable_intelligence BOOLEAN NOT NULL DEFAULT 0")
    if "source_job_id" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN source_job_id TEXT")
    if "source_artifact_path" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN source_artifact_path TEXT")
    if "source_artifact_kind" not in job_columns:
        statements.append("ALTER TABLE jobs ADD COLUMN source_artifact_kind TEXT")

    job_indexes = {index["name"] for index in inspector.get_indexes("jobs")}
    if "ix_jobs_project_id" not in job_indexes:
        statements.append("CREATE INDEX IF NOT EXISTS ix_jobs_project_id ON jobs (project_id)")

    if not statements:
        return

    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))


@contextmanager
def session_scope(database_url: str | None = None) -> Iterator:
    session = get_session_factory(database_url)()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
