from __future__ import annotations

from datetime import datetime, timezone

import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from scanner_core.db import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_text() -> str:
    return str(uuid.uuid4())


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(Text, primary_key=True, default=_uuid_text)
    name: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    jobs: Mapped[list["Job"]] = relationship(
        "Job",
        back_populates="project",
        order_by="Job.created_at.desc()",
    )


class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    project_id: Mapped[str | None] = mapped_column(Text, ForeignKey("projects.id", ondelete="RESTRICT"), nullable=True, index=True)
    project_name: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_name: Mapped[str] = mapped_column(Text, nullable=False)
    analysis_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    artifact_type_hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    auto_analyze_embedded_artifacts: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enable_external_tools: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enable_intelligence: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    artifact_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(Text, default="queued", nullable=False)
    phase: Mapped[str] = mapped_column(Text, default="queued", nullable=False)
    storage_path: Mapped[str] = mapped_column(Text, nullable=False)
    results_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    final_report_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    final_analysis_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    codex_session_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    codex_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    celery_task_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retry_of_job_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_job_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_artifact_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_artifact_kind: Mapped[str | None] = mapped_column(Text, nullable=True)

    project: Mapped[Project | None] = relationship("Project", back_populates="jobs")
    events: Mapped[list["JobEvent"]] = relationship(
        "JobEvent",
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="JobEvent.sequence",
    )


class JobEvent(Base):
    __tablename__ = "job_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(Text, ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    phase: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    tool: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(Text, default="info", nullable=False)
    payload_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    job: Mapped[Job] = relationship("Job", back_populates="events")
