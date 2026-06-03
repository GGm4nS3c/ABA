from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


EventSink = Callable[[str, str, str, str, str | None, str, dict[str, Any] | None], None]


@dataclass(slots=True)
class JobRuntimeSpec:
    job_id: str
    project_name: str
    artifact_path: Path
    analysis_context: str | None = None
    artifact_type_hint: str | None = None
    auto_analyze_embedded_artifacts: bool = False
    enable_external_tools: bool = False
    enable_intelligence: bool = False
    artifact_storage_uri: str | None = None


@dataclass(slots=True)
class AnalysisOutcome:
    artifact_type: str
    lane_name: str
    report: dict[str, Any]
    persisted_dir: Path | None
    report_path: Path | None
    analysis_path: Path | None
    codex_session_id: str | None = None
    codex_summary: str | None = None
    codex_events: list[dict[str, Any]] = field(default_factory=list)
