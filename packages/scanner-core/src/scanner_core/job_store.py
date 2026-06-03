from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from scanner_core.models import Job, JobEvent, Project


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def create_job(
    session: Session,
    *,
    project: Project,
    artifact_name: str,
    storage_path: str,
    analysis_context: str | None = None,
    artifact_type_hint: str | None = None,
    auto_analyze_embedded_artifacts: bool = False,
    enable_external_tools: bool = False,
    enable_intelligence: bool = False,
    retry_of_job_id: str | None = None,
    source_job_id: str | None = None,
    source_artifact_path: str | None = None,
    source_artifact_kind: str | None = None,
) -> Job:
    job = Job(
        id=str(uuid.uuid4()),
        project_id=project.id,
        project_name=project.name,
        artifact_name=artifact_name,
        analysis_context=(analysis_context or "").strip() or None,
        artifact_type_hint=artifact_type_hint,
        auto_analyze_embedded_artifacts=bool(auto_analyze_embedded_artifacts),
        enable_external_tools=bool(enable_external_tools),
        enable_intelligence=bool(enable_intelligence),
        storage_path=storage_path,
        status="queued",
        phase="queued",
        retry_of_job_id=retry_of_job_id,
        source_job_id=source_job_id,
        source_artifact_path=source_artifact_path,
        source_artifact_kind=source_artifact_kind,
    )
    session.add(job)
    session.flush()
    return job


def create_project(session: Session, *, name: str, description: str = "") -> Project:
    normalized_name = (name or "").strip()
    if not normalized_name:
        raise ValueError("project_name_required")
    project = Project(name=normalized_name, description=(description or "").strip())
    session.add(project)
    session.flush()
    return project


def get_project(session: Session, project_id: str) -> Project | None:
    return session.get(Project, project_id)


def get_project_by_name(session: Session, name: str) -> Project | None:
    normalized_name = (name or "").strip()
    if not normalized_name:
        return None
    return session.scalar(select(Project).where(Project.name == normalized_name))


def ensure_project(session: Session, *, name: str, description: str = "") -> Project:
    existing = get_project_by_name(session, name)
    if existing is not None:
        return existing
    return create_project(session, name=name, description=description)


def next_event_sequence(session: Session, job_id: str) -> int:
    current = session.scalar(select(func.max(JobEvent.sequence)).where(JobEvent.job_id == job_id))
    return int(current or 0) + 1


def add_event(
    session: Session,
    *,
    job_id: str,
    kind: str,
    phase: str,
    title: str,
    message: str,
    tool: str | None = None,
    severity: str = "info",
    payload: dict[str, Any] | None = None,
) -> JobEvent:
    event = JobEvent(
        job_id=job_id,
        sequence=next_event_sequence(session, job_id),
        kind=kind,
        phase=phase,
        title=title,
        message=message,
        tool=tool,
        severity=severity,
        payload_json=json.dumps(payload, ensure_ascii=True) if payload is not None else None,
    )
    session.add(event)
    session.flush()
    return event


def serialize_event(event: JobEvent) -> dict[str, Any]:
    return {
        "timestamp": event.created_at.isoformat(),
        "job_id": event.job_id,
        "kind": event.kind,
        "phase": event.phase,
        "title": event.title,
        "message": event.message,
        "tool": event.tool,
        "severity": event.severity,
        "payload": json.loads(event.payload_json) if event.payload_json else None,
        "sequence": event.sequence,
    }


def serialize_job(job: Job) -> dict[str, Any]:
    project = job.project
    return {
        "id": job.id,
        "project_id": job.project_id,
        "project_name": project.name if project is not None else job.project_name,
        "project_description": project.description if project is not None else "",
        "artifact_name": job.artifact_name,
        "analysis_context": job.analysis_context,
        "artifact_type_hint": job.artifact_type_hint,
        "auto_analyze_embedded_artifacts": job.auto_analyze_embedded_artifacts,
        "enable_external_tools": job.enable_external_tools,
        "enable_intelligence": job.enable_intelligence,
        "artifact_type": job.artifact_type,
        "status": job.status,
        "phase": job.phase,
        "storage_path": job.storage_path,
        "results_path": job.results_path,
        "codex_session_id": job.codex_session_id,
        "final_report_path": job.final_report_path,
        "final_analysis_path": job.final_analysis_path,
        "codex_summary": job.codex_summary,
        "error_message": job.error_message,
        "celery_task_id": job.celery_task_id,
        "cancel_requested": job.cancel_requested,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "retry_of_job_id": job.retry_of_job_id,
        "source_job_id": job.source_job_id,
        "source_artifact_path": job.source_artifact_path,
        "source_artifact_kind": job.source_artifact_kind,
    }


def serialize_project(
    project: Project,
    *,
    job_count: int = 0,
    last_job_at: datetime | None = None,
    artifact_type_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "created_at": project.created_at.isoformat() if project.created_at else None,
        "updated_at": project.updated_at.isoformat() if project.updated_at else None,
        "job_count": job_count,
        "last_job_at": last_job_at.isoformat() if last_job_at else None,
        "artifact_type_counts": artifact_type_counts or {},
    }


def summarize_projects(session: Session, *, projects: list[Project] | None = None) -> list[dict[str, Any]]:
    project_rows = projects or session.scalars(select(Project).order_by(Project.updated_at.desc(), Project.created_at.desc())).all()
    if not project_rows:
        return []

    project_ids = [project.id for project in project_rows]
    stats: dict[str, dict[str, Any]] = {
        project.id: {"job_count": 0, "last_job_at": None, "artifact_type_counts": defaultdict(int)} for project in project_rows
    }
    project_jobs = session.scalars(
        select(Job).where(Job.project_id.in_(project_ids)).order_by(Job.created_at.desc())
    ).all()
    for job in project_jobs:
        if not job.project_id:
            continue
        record = stats[job.project_id]
        record["job_count"] += 1
        created_at = job.created_at
        if created_at and (record["last_job_at"] is None or created_at > record["last_job_at"]):
            record["last_job_at"] = created_at
        artifact_key = job.artifact_type or job.artifact_type_hint or "pending"
        record["artifact_type_counts"][artifact_key] += 1

    items = [
        serialize_project(
            project,
            job_count=stats[project.id]["job_count"],
            last_job_at=stats[project.id]["last_job_at"],
            artifact_type_counts=dict(stats[project.id]["artifact_type_counts"]),
        )
        for project in project_rows
    ]
    items.sort(key=lambda item: ((item["last_job_at"] or ""), (item["updated_at"] or "")), reverse=True)
    return items


def load_json_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    resolved = Path(path)
    if not resolved.exists():
        return {}
    return json.loads(resolved.read_text(encoding="utf-8"))
