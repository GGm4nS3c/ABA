from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from sqlalchemy import select

from scanner_core.db import init_db, session_scope
from scanner_core.job_store import add_event, create_job, ensure_project, serialize_event, utcnow
from scanner_core.models import Job, JobEvent, Project
from scanner_core.orchestrator import analyze_job
from scanner_core.settings import load_platform_config
from scanner_core.storage import get_artifact_storage
from scanner_core.types import JobRuntimeSpec
from scanner_worker.celery_app import celery_app

PHASE_STATUS_MAP = {
    "queued": "queued",
    "classified": "queued",
    "materializing": "running",
    "classification": "running",
    "analysis": "running",
    "persisted": "running",
    "codex_synthesis": "running",
    "completed": "completed",
    "failed": "failed",
    "cancelling": "cancelling",
    "cancelled": "cancelled",
}


def _emit_job_event(
    *,
    job_id: str,
    kind: str,
    phase: str,
    title: str,
    message: str,
    tool: str | None = None,
    severity: str = "info",
    payload: dict | None = None,
) -> None:
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            return
        job.phase = phase
        if kind == "job.started":
            job.status = "running"
        elif kind == "job.completed":
            job.status = "completed"
        elif kind == "job.failed":
            job.status = "failed"
        elif kind == "job.cancel_requested":
            job.status = "cancelling"
        else:
            job.status = PHASE_STATUS_MAP.get(phase, job.status)
        add_event(
            session,
            job_id=job_id,
            kind=kind,
            phase=phase,
            title=title,
            message=message,
            tool=tool,
            severity=severity,
            payload=payload,
        )


def _write_run_log(job_id: str, *, runtime: dict, preferred_dir: Path | None = None) -> Path:
    target_dir = preferred_dir or Path(str(runtime["storage"]["local_root"])).expanduser() / "job-logs" / job_id
    target_dir.mkdir(parents=True, exist_ok=True)
    log_path = target_dir / "run.log"
    with session_scope() as session:
        event_rows = session.scalars(
            select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.sequence.asc())
        ).all()
        events = [serialize_event(event) for event in event_rows]
    lines: list[str] = []
    for event in events:
        header = f"[{event['timestamp']}] {event['severity'].upper():<7} {event['phase']:<18} {event['kind']}"
        if event.get("tool"):
            header += f" [{event['tool']}]"
        lines.append(header)
        lines.append(f"  {event['title']}: {event['message']}")
        if event.get("payload") is not None:
            lines.append(f"  payload={json.dumps(event['payload'], ensure_ascii=True)}")
        lines.append("")
    log_path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")
    return log_path


def _resolve_results_relative(results_root: Path, raw_path: str | None) -> tuple[Path, str] | None:
    value = str(raw_path or "").strip()
    if not value:
        return None
    root = results_root.resolve()
    candidate = Path(value)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (results_root / candidate).resolve()
    if root not in resolved.parents and resolved != root:
        return None
    return resolved, str(resolved.relative_to(root))


def _embedded_artifact_entries(results_root: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    catalog = report.get("embedded_artifact_catalog", []) or []
    if isinstance(catalog, list):
        for item in catalog:
            if not isinstance(item, dict) or not bool(item.get("auto_review_eligible")):
                continue
            source_artifact_kind = str(item.get("source_artifact_kind") or "embedded_artifact").strip() or "embedded_artifact"
            artifact_type = str(item.get("artifact_type") or item.get("artifact_type_hint") or "").strip()
            relative_candidate = str(item.get("relative_path") or item.get("path") or "").strip()
            candidate = _resolve_results_relative(results_root, relative_candidate)
            if candidate is None or not candidate[0].is_file() or not artifact_type:
                continue
            _, relative_path = candidate
            key = (source_artifact_kind, relative_path)
            if key in seen:
                continue
            seen.add(key)
            type_label = str(item.get("type_label") or item.get("kind") or "Artefacto").strip()
            entries.append(
                {
                    "artifact_type": artifact_type,
                    "artifact_name": str(item.get("name") or Path(relative_path).name),
                    "storage_filename": candidate[0].name,
                    "source_path": candidate[0],
                    "relative_path": relative_path,
                    "source_artifact_kind": source_artifact_kind,
                    "analysis_context": " ".join(
                        part
                        for part in [
                            f"{type_label} descubierta dentro del firmware analizado.",
                            f"Ruta interna: {relative_path}.",
                        ]
                        if part
                    ).strip(),
                }
            )
        if entries:
            return entries

    for item in report.get("apk_inventory", []) or []:
        if not isinstance(item, dict) or not item.get("reviewable"):
            continue
        candidate = _resolve_results_relative(
            results_root,
            str(item.get("relative_path") or item.get("path") or "").strip(),
        )
        if candidate is None or not candidate[0].is_file():
            continue
        _, relative_path = candidate
        key = ("embedded_apk", relative_path)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            {
                "artifact_type": "apk",
                "artifact_name": str(item.get("name") or Path(relative_path).name),
                "storage_filename": candidate[0].name,
                "source_path": candidate[0],
                "relative_path": relative_path,
                "source_artifact_kind": "embedded_apk",
                "analysis_context": " ".join(
                    part
                    for part in [
                        "APK descubierta dentro del firmware analizado.",
                        f"Ruta interna: {relative_path}.",
                    ]
                    if part
                ).strip(),
            }
        )

    embedded_reports = ((report.get("artifacts") or {}).get("embedded_elf_reports") or [])
    for item in embedded_reports:
        if not isinstance(item, dict):
            continue
        candidate = _resolve_results_relative(results_root, str(item.get("sample_path") or "").strip())
        if candidate is None or not candidate[0].is_file():
            continue
        _, relative_path = candidate
        key = ("embedded_elf", relative_path)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            {
                "artifact_type": "elf",
                "artifact_name": Path(relative_path).name,
                "storage_filename": candidate[0].name,
                "source_path": candidate[0],
                "relative_path": relative_path,
                "source_artifact_kind": "embedded_elf",
                "analysis_context": " ".join(
                    part
                    for part in [
                        "Binario ELF embebido descubierto dentro del firmware analizado.",
                        f"Ruta interna: {relative_path}.",
                    ]
                    if part
                ).strip(),
            }
        )

    return entries


def _spawn_embedded_child_jobs(job_id: str, *, report: dict[str, Any], runtime: dict[str, Any]) -> list[str]:
    with session_scope() as session:
        parent = session.get(Job, job_id)
        if not parent or not parent.auto_analyze_embedded_artifacts or not parent.results_path:
            return []
        if parent.status != "completed":
            return []
        if (parent.artifact_type or parent.artifact_type_hint) != "firmware":
            return []

        results_root = Path(parent.results_path)
        entries = _embedded_artifact_entries(results_root, report)
        if not entries:
            add_event(
                session,
                job_id=parent.id,
                kind="embedded_auto_analysis.skipped",
                phase=parent.phase,
                title="Autoanálisis de artefactos embebidos sin candidatos",
                message="No se detectaron APKs reviewables ni binarios ELF embebidos para lanzar análisis hijo.",
                payload={"apks": 0, "elfs": 0},
            )
            return []

        project = parent.project or (session.get(Project, parent.project_id) if parent.project_id else None)
        if project is None:
            project = ensure_project(session, name=parent.project_name, description="")
        project.updated_at = utcnow()

        storage = get_artifact_storage(runtime)
        created_ids: list[str] = []
        apk_count = 0
        elf_count = 0
        failures: list[str] = []

        for entry in entries:
            try:
                child = create_job(
                    session,
                    project=project,
                    artifact_name=entry["artifact_name"],
                    storage_path="pending://embedded-artifact",
                    analysis_context=" | ".join(
                        part
                        for part in [
                            entry["analysis_context"],
                            f"Firmware origen: {parent.artifact_name}.",
                            (parent.analysis_context or "").strip(),
                        ]
                        if part
                    ),
                    artifact_type_hint=entry["artifact_type"],
                    auto_analyze_embedded_artifacts=False,
                    enable_external_tools=parent.enable_external_tools,
                    enable_intelligence=False,
                    source_job_id=parent.id,
                    source_artifact_path=entry["relative_path"],
                    source_artifact_kind=entry["source_artifact_kind"],
                )
                stored = storage.save_local_file(
                    job_id=child.id,
                    source_path=entry["source_path"],
                    filename=entry.get("storage_filename") or Path(str(entry["source_path"])).name,
                )
                child.storage_path = stored.uri
                child.artifact_type = entry["artifact_type"]
                child.phase = "classified"
                child.status = "queued"
                add_event(
                    session,
                    job_id=child.id,
                    kind="job.created",
                    phase="queued",
                    title="Job hijo creado",
                    message=f"Se creó automáticamente a partir del firmware {parent.id}.",
                    payload={
                        "source_job_id": parent.id,
                        "source_artifact_kind": entry["source_artifact_kind"],
                        "source_artifact_path": entry["relative_path"],
                    },
                )
                add_event(
                    session,
                    job_id=child.id,
                    kind="job.classified",
                    phase="classified",
                    title="Clasificación inicial",
                    message=f"Detección temprana: {entry['artifact_type']} a partir de artefacto embebido.",
                    payload={
                        "artifact_type": entry["artifact_type"],
                        "source_artifact_kind": entry["source_artifact_kind"],
                        "source_artifact_path": entry["relative_path"],
                    },
                )
                created_ids.append(child.id)
                if entry["artifact_type"] == "apk":
                    apk_count += 1
                elif entry["artifact_type"] == "elf":
                    elf_count += 1
            except Exception as exc:
                failures.append(f"{entry['relative_path']}: {exc}")

        severity = "warning" if failures else "info"
        add_event(
            session,
            job_id=parent.id,
            kind="embedded_auto_analysis.created" if created_ids else "embedded_auto_analysis.skipped",
            phase=parent.phase,
            title="Autoanálisis de artefactos embebidos",
            message=(
                f"Se crearon {len(created_ids)} jobs hijo automáticamente: "
                f"{apk_count} APKs y {elf_count} binarios ELF."
                if created_ids
                else "No fue posible crear jobs hijo para los artefactos embebidos detectados."
            ),
            severity=severity,
            payload={
                "child_job_ids": created_ids,
                "apk_jobs": apk_count,
                "elf_jobs": elf_count,
                "failures": failures[:20],
            },
        )
        return created_ids


@celery_app.task(name="scanner_worker.run_analysis_job")
def run_analysis_job(job_id: str) -> dict[str, object]:
    init_db()
    runtime = load_platform_config()["config"]
    workspace_root = Path(str(runtime["worker"]["workspace_root"])).expanduser()
    workspace_root.mkdir(parents=True, exist_ok=True)
    work_dir = workspace_root / job_id
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            return {"ok": False, "status": "job_not_found", "job_id": job_id}
        if job.cancel_requested:
            job.status = "cancelled"
            job.phase = "cancelled"
            job.finished_at = utcnow()
            add_event(
                session,
                job_id=job_id,
                kind="job.cancelled",
                phase="cancelled",
                title="Job cancelado",
                message="El job fue cancelado antes de iniciar.",
            )
            return {"ok": False, "status": "cancelled"}
        job.started_at = utcnow()
        job.status = "running"
        job.phase = "materializing"

    storage = get_artifact_storage(runtime)
    with session_scope() as session:
        job = session.get(Job, job_id)
        assert job is not None
        local_artifact = storage.materialize(job.storage_path, work_dir / "input")
        add_event(
            session,
            job_id=job_id,
            kind="artifact.materialized",
            phase="materializing",
            title="Artefacto materializado",
            message=f"Archivo listo en {local_artifact}",
            payload={"local_artifact_path": str(local_artifact)},
        )
        spec = JobRuntimeSpec(
            job_id=job_id,
            project_name=job.project_name,
            artifact_path=local_artifact,
            analysis_context=job.analysis_context,
            artifact_type_hint=job.artifact_type_hint,
            auto_analyze_embedded_artifacts=job.auto_analyze_embedded_artifacts,
            enable_external_tools=job.enable_external_tools,
            enable_intelligence=job.enable_intelligence,
            artifact_storage_uri=job.storage_path,
        )

    try:
        def _emit_bound(
            kind: str,
            phase: str,
            title: str,
            message: str,
            tool: str | None = None,
            severity: str = "info",
            payload: dict | None = None,
        ) -> None:
            _emit_job_event(
                job_id=job_id,
                kind=kind,
                phase=phase,
                title=title,
                message=message,
                tool=tool,
                severity=severity,
                payload=payload,
            )

        outcome = analyze_job(
            spec,
            emit_event=_emit_bound,
            runtime_config=runtime,
        )
        with session_scope() as session:
            job = session.get(Job, job_id)
            assert job is not None
            job.artifact_type = outcome.artifact_type
            job.results_path = str(outcome.persisted_dir) if outcome.persisted_dir else None
            job.final_report_path = str(outcome.report_path) if outcome.report_path else None
            job.final_analysis_path = str(outcome.analysis_path) if outcome.analysis_path else None
            job.codex_session_id = outcome.codex_session_id
            job.codex_summary = outcome.codex_summary
            job.finished_at = utcnow()
            if job.cancel_requested:
                job.status = "cancelled"
                job.phase = "cancelled"
            elif outcome.report.get("scan", {}).get("status") == "error":
                job.status = "failed"
                job.phase = "failed"
            else:
                job.status = "completed"
                job.phase = "completed"
        log_path = _write_run_log(job_id, runtime=runtime, preferred_dir=outcome.persisted_dir)
        if outcome.persisted_dir and outcome.report_path:
            outcome.report.setdefault("artifacts", {})["run_log_path"] = str(log_path)
            outcome.report_path.write_text(json.dumps(outcome.report, indent=2, ensure_ascii=True), encoding="utf-8")
        child_job_ids: list[str] = []
        if outcome.persisted_dir:
            try:
                child_job_ids = _spawn_embedded_child_jobs(job_id, report=outcome.report, runtime=runtime)
            except Exception as exc:
                _emit_job_event(
                    job_id=job_id,
                    kind="embedded_auto_analysis.failed",
                    phase="completed",
                    title="Falló el autoanálisis de artefactos embebidos",
                    message=str(exc),
                    severity="warning",
                )
        for child_job_id in child_job_ids:
            task = run_analysis_job.delay(child_job_id)
            with session_scope() as session:
                child_job = session.get(Job, child_job_id)
                if child_job:
                    child_job.celery_task_id = task.id
        return {
            "ok": True,
            "artifact_type": outcome.artifact_type,
            "results_path": str(outcome.persisted_dir) if outcome.persisted_dir else None,
            "spawned_child_jobs": child_job_ids,
        }
    except Exception as exc:
        with session_scope() as session:
            job = session.get(Job, job_id)
            if job:
                job.status = "failed"
                job.phase = "failed"
                job.error_message = str(exc)
                job.finished_at = utcnow()
                add_event(
                    session,
                    job_id=job_id,
                    kind="job.failed",
                    phase="failed",
                    title="Job fallido",
                    message=str(exc),
                    severity="error",
                )
        _write_run_log(job_id, runtime=runtime)
        raise
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
