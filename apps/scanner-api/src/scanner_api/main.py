from __future__ import annotations

import asyncio
import json
import shutil
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select

from scanner_core.db import init_db, session_scope
from scanner_core.legacy import infer_artifact_type
from scanner_core.job_store import (
    add_event,
    create_job,
    create_project as create_project_record,
    ensure_project,
    get_project as get_project_record,
    load_json_file,
    serialize_event,
    serialize_job,
    summarize_projects,
    utcnow,
)
from scanner_core.models import Job, JobEvent, Project
from scanner_core.intelligence_runner import (
    _observable_candidate_host,
    _observable_cleaning_policy,
    _observable_host_cleaning_reason,
    _observable_source_filter_reason,
    _observable_value_cleaning_reason,
)
from scanner_core.result_payloads import compact_analysis_payload, compact_report_payload
from scanner_core.runtime_status import runtime_overview
from scanner_core.settings import load_platform_config
from scanner_core.settings_manager import (
    list_project_agents,
    list_skills,
    read_named_config,
    read_skill,
    read_tools_document,
    set_external_tool_enabled,
    write_named_config,
    write_skill,
    write_tools_document,
)
from scanner_core.storage import get_artifact_storage, list_result_files, read_result_file, search_result_files
from scanner_mcp.config import load_scanner_config
from scanner_worker.celery_app import celery_app
from scanner_worker.tasks import run_analysis_job
from scanner_api.schemas import (
    ArtifactContentResponse,
    ArtifactCollectionResponse,
    DocumentResponse,
    DocumentUpdateRequest,
    EmbeddedArtifactReviewRequest,
    EmbeddedApkReviewRequest,
    ExternalToolUpdateRequest,
    ArtifactSearchResponse,
    JobEventCollectionResponse,
    JobCollectionResponse,
    JobCreateResponse,
    ObservableBucketResponse,
    ProjectCollectionResponse,
    ProjectCreateRequest,
    ProjectResponse,
    ProjectUpdateRequest,
    SkillDocumentResponse,
    SkillUpdateRequest,
)

RUNTIME = load_platform_config()["config"]
ARTIFACT_TREE_LIMIT = 5_000
OBSERVABLE_BUCKET_KEYS: dict[str, tuple[str, ...]] = {
    "domains": ("domains",),
    "urls": ("urls",),
    "endpoints": ("endpoints", "api_endpoints"),
    "ips": ("ips",),
    "secrets": ("secrets",),
}
OBSERVABLE_VIEWS = {"cleaned", "raw", "skipped", "review", "ai_selected", "ai_discarded"}
PRESENTATION_FILTER_BUCKETS = {"domains", "urls", "endpoints", "api_endpoints"}
OBSERVABLE_SNIPPET_CONTEXT_CHARS = 180
OBSERVABLE_SNIPPET_CONTEXT_LINES = 2
OBSERVABLE_SNIPPET_MAX_LINE_CHARS = 420
OBSERVABLE_SNIPPET_MAX_TOTAL_CHARS = 1600
ACTIVE_JOB_STATUSES = {"queued", "running", "cancelling"}
TERMINAL_JOB_STATUSES = {"completed", "failed", "cancelled"}


def _limited_artifact_collection(base_dir: Path) -> dict[str, Any]:
    items = list_result_files(base_dir, max_items=ARTIFACT_TREE_LIMIT + 1)
    return {
        "items": items[:ARTIFACT_TREE_LIMIT],
        "truncated": len(items) > ARTIFACT_TREE_LIMIT,
        "limit": ARTIFACT_TREE_LIMIT,
    }


def _load_cached_compact_payload(
    source_path: str | None,
    *,
    cache_filename: str,
    compact_builder,
) -> dict[str, Any]:
    if not source_path:
        return {}
    source = Path(source_path)
    if not source.exists():
        return {}
    cache_path = source.parent / "ai-results" / "cache" / cache_filename
    try:
        if cache_path.exists() and cache_path.stat().st_mtime >= source.stat().st_mtime:
            cached = load_json_file(str(cache_path))
            if cached:
                return cached
    except OSError:
        pass

    payload = load_json_file(str(source))
    if not isinstance(payload, dict):
        return {}
    compact_payload = compact_builder(payload)
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(compact_payload, indent=2, ensure_ascii=True), encoding="utf-8")
    except OSError:
        pass
    return compact_payload


def _global_external_tools_enabled(artifact_type: str | None = None) -> bool:
    external = (RUNTIME.get("tools", {}) or {}).get("external", {}) or {}
    selected_type = str(artifact_type or "").strip()
    for meta in external.values():
        if not isinstance(meta, dict) or not bool(meta.get("enabled")):
            continue
        lanes = {str(item) for item in meta.get("lanes", [])}
        if not selected_type or selected_type in lanes:
            return True
    return False


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Scanner Platform API",
    version="0.1.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(RUNTIME["api"]["cors_origins"]),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _get_job(job_id: str) -> Job:
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        session.expunge(job)
        return job


def _project_summary(session, project: Project) -> dict[str, Any]:
    items = summarize_projects(session, projects=[project])
    return items[0]


def _get_project(project_id: str) -> Project:
    with session_scope() as session:
        project = get_project_record(session, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="project_not_found")
        session.expunge(project)
        return project


def _enqueue_job(job_id: str) -> str:
    task = run_analysis_job.delay(job_id)
    with session_scope() as session:
        job = session.get(Job, job_id)
        if job:
            job.celery_task_id = task.id
    return task.id


def _resolve_within(base_dir: Path, relative_path: str) -> Path:
    root = base_dir.resolve()
    target = (base_dir / relative_path).resolve()
    if root not in target.parents and target != root:
        raise HTTPException(status_code=400, detail="artifact_path_outside_results")
    return target


def _load_job_report(job: Job) -> dict[str, Any]:
    report = load_json_file(job.final_report_path)
    if report:
        return report
    if job.results_path:
        fallback_report = load_json_file(str(Path(job.results_path) / "report.json"))
        if fallback_report:
            return fallback_report
    return {}


def _load_job_analysis(job: Job) -> dict[str, Any]:
    analysis = load_json_file(job.final_analysis_path)
    if analysis:
        return analysis
    report = _load_job_report(job)
    embedded = report.get("analysis") if isinstance(report, dict) else None
    return embedded if isinstance(embedded, dict) else {}


def _lookup_bucket_value(mapping: Any, bucket: str) -> Any:
    if not isinstance(mapping, dict):
        return None
    for key in OBSERVABLE_BUCKET_KEYS.get(bucket, (bucket,)):
        value = mapping.get(key)
        if value:
            return value
    return None


def _observable_value_for_presentation_filter(item: dict[str, Any]) -> str:
    return str(
        item.get("normalized_value")
        or item.get("raw_value")
        or item.get("value")
        or item.get("endpoint_value")
        or ""
    ).strip()


def _normalize_observable_for_presentation_filter(item: Any) -> dict[str, Any]:
    normalized = dict(item) if isinstance(item, dict) else {"value": item}
    value = _observable_value_for_presentation_filter(normalized)
    if value:
        normalized.setdefault("normalized_value", value)
        normalized.setdefault("raw_value", value)
        normalized.setdefault("value", value)
    return normalized


def _presentation_filter_reason(
    bucket: str,
    item: dict[str, Any],
    report: dict[str, Any],
    config: dict[str, Any],
) -> str:
    normalized_bucket = "endpoints" if bucket == "api_endpoints" else bucket
    if normalized_bucket not in {"domains", "urls", "endpoints"}:
        return ""
    normalized_item = _normalize_observable_for_presentation_filter(item)
    policy = _observable_cleaning_policy(config)
    source_reason = _observable_source_filter_reason(normalized_bucket, normalized_item, report, config)
    if source_reason:
        return source_reason
    value_reason = _observable_value_cleaning_reason(normalized_bucket, normalized_item, policy)
    if value_reason:
        return value_reason
    host = _observable_candidate_host(normalized_bucket, normalized_item)
    return _observable_host_cleaning_reason(normalized_bucket, host, normalized_item, policy) if host else ""


def _filter_observable_items_for_presentation(
    bucket: str,
    items: list[Any],
    report: dict[str, Any],
    config: dict[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    if bucket not in PRESENTATION_FILTER_BUCKETS:
        normalized = [item if isinstance(item, dict) else {"value": item} for item in items]
        return normalized, 0
    kept: list[dict[str, Any]] = []
    filtered_count = 0
    for item in items:
        normalized_item = _normalize_observable_for_presentation_filter(item)
        if _presentation_filter_reason(bucket, normalized_item, report, config):
            filtered_count += 1
            continue
        kept.append(normalized_item)
    return kept, filtered_count


def _apply_presentation_filters_to_payload(payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return payload
    filtered_payload = json.loads(json.dumps(payload))
    metadata = {
        "enabled": True,
        "mode": "current_yaml_presentation",
        "filtered_counts": {},
    }
    kept_counts: dict[str, int] = {}
    findings = filtered_payload.get("findings")
    if isinstance(findings, dict):
        for bucket in sorted(PRESENTATION_FILTER_BUCKETS):
            values = findings.get(bucket)
            if not isinstance(values, list):
                continue
            kept, filtered_count = _filter_observable_items_for_presentation(bucket, values, filtered_payload, config)
            findings[bucket] = kept
            kept_counts[bucket] = len(kept)
            if filtered_count:
                metadata["filtered_counts"][bucket] = filtered_count
    reviews = filtered_payload.get("intelligence_reviews")
    if isinstance(reviews, dict):
        for bucket in sorted(PRESENTATION_FILTER_BUCKETS):
            review = reviews.get(bucket)
            if not isinstance(review, dict):
                continue
            for key in ("selected", "discarded"):
                values = review.get(key)
                if not isinstance(values, list):
                    continue
                kept, filtered_count = _filter_observable_items_for_presentation(bucket, values, filtered_payload, config)
                review[key] = kept
                review[f"{key}_count"] = len(kept)
                if filtered_count:
                    metadata["filtered_counts"][f"intelligence_reviews.{bucket}.{key}"] = filtered_count
            if isinstance(review.get("selected"), list):
                review["selected_count"] = len(review["selected"])
            if isinstance(review.get("discarded"), list):
                review["discarded_count"] = len(review["discarded"])
    observable_summary = filtered_payload.get("observable_summary")
    findings = filtered_payload.get("findings")
    if isinstance(observable_summary, dict) and isinstance(findings, dict):
        for bucket, count_key in (
            ("domains", "domains_count"),
            ("urls", "urls_count"),
            ("endpoints", "endpoints_count"),
            ("api_endpoints", "api_endpoints_count"),
        ):
            values = findings.get(bucket)
            if isinstance(values, list) and count_key in observable_summary:
                observable_summary[count_key] = len(values)
        total = 0
        for count_key in ("domains_count", "urls_count", "endpoints_count", "api_endpoints_count", "ips_count", "secrets_count"):
            total += int(observable_summary.get(count_key) or 0)
        if total:
            observable_summary["total"] = total
            observable_summary["total_observables"] = total
    cleaning_summary = filtered_payload.get("observable_cleaning_summary")
    if isinstance(cleaning_summary, dict):
        buckets = cleaning_summary.get("buckets")
        if isinstance(buckets, dict):
            for bucket, kept_count in kept_counts.items():
                bucket_summary = buckets.get(bucket)
                if not isinstance(bucket_summary, dict):
                    continue
                previous_cleaned = int(bucket_summary.get("cleaned_count") or kept_count)
                bucket_summary["cleaned_count"] = kept_count
                bucket_summary["presentation_filtered_count"] = max(previous_cleaned - kept_count, 0)
    filtered_payload["presentation_filters"] = metadata
    return filtered_payload


def _relative_to_root(root: Path, target: Path) -> str | None:
    try:
        return str(target.resolve().relative_to(root.resolve()))
    except ValueError:
        return None


def _observable_path_from_payloads(
    *,
    report: dict[str, Any],
    analysis: dict[str, Any],
    bucket: str,
    view: str,
    results_root: Path,
) -> Path | None:
    artifacts = report.get("artifacts", {}) if isinstance(report, dict) else {}
    artifacts = artifacts if isinstance(artifacts, dict) else {}
    candidates: list[Any] = []
    if view == "raw":
        candidates.append(_lookup_bucket_value(artifacts.get("observable_raw_paths"), bucket))
    elif view == "cleaned":
        candidates.extend(
            [
                _lookup_bucket_value(artifacts.get("observable_cleaned_paths"), bucket),
                _lookup_bucket_value(analysis.get("observable_cleaned_paths"), bucket),
                _lookup_bucket_value(artifacts.get("observable_clean_paths"), bucket),
                _lookup_bucket_value(artifacts.get("observable_raw_paths"), bucket),
            ]
        )
    elif view == "skipped":
        candidates.append(_lookup_bucket_value(artifacts.get("observable_prefilter_skipped_paths"), bucket))
    elif view == "review":
        candidates.append(_lookup_bucket_value(artifacts.get("observable_prefilter_review_paths"), bucket))
    elif view in {"ai_selected", "ai_discarded"}:
        candidates.append(_lookup_bucket_value(artifacts.get("intelligence_review_paths"), bucket))

    for raw_candidate in candidates:
        candidate = str(raw_candidate or "").strip()
        if not candidate:
            continue
        target = Path(candidate)
        if not target.is_absolute():
            target = results_root / target
        resolved = target.resolve()
        if _relative_to_root(results_root, resolved) is None:
            raise HTTPException(status_code=400, detail="artifact_path_outside_results")
        return resolved
    return None


def _read_jsonl_window(path: Path | None, *, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    if path is None or not path.exists() or not path.is_file():
        return [], 0
    items: list[dict[str, Any]] = []
    total = 0
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            if total >= offset and len(items) < limit:
                try:
                    parsed = json.loads(line)
                    items.append(parsed if isinstance(parsed, dict) else {"value": parsed})
                except json.JSONDecodeError:
                    items.append({"raw_line": line})
            total += 1
    return items, total


def _read_jsonl_filtered_window(
    path: Path | None,
    *,
    bucket: str,
    report: dict[str, Any],
    config: dict[str, Any],
    limit: int,
    offset: int,
) -> tuple[list[dict[str, Any]], int, int]:
    if path is None or not path.exists() or not path.is_file():
        return [], 0, 0
    items: list[dict[str, Any]] = []
    total = 0
    filtered_count = 0
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed: Any = json.loads(line)
            except json.JSONDecodeError:
                parsed = {"raw_line": line}
            normalized = parsed if isinstance(parsed, dict) else {"value": parsed}
            normalized = _normalize_observable_for_presentation_filter(normalized)
            if _presentation_filter_reason(bucket, normalized, report, config):
                filtered_count += 1
                continue
            if total >= offset and len(items) < limit:
                items.append(normalized)
            total += 1
    return items, total, filtered_count


def _observable_item_terms(item: dict[str, Any]) -> list[str]:
    terms: list[str] = []
    for key in ("normalized_value", "value", "raw_value", "endpoint_value"):
        value = str(item.get(key) or "").strip()
        if value and value not in terms:
            terms.append(value)
    return terms


def _crop_observable_line(line: str, terms: list[str]) -> tuple[str, bool]:
    if len(line) <= OBSERVABLE_SNIPPET_MAX_LINE_CHARS:
        return line, False

    lowered = line.lower()
    best_index = -1
    best_term = ""
    for term in terms:
        if not term:
            continue
        index = lowered.find(term.lower())
        if index >= 0 and (best_index < 0 or index < best_index):
            best_index = index
            best_term = term

    if best_index < 0:
        return line[:OBSERVABLE_SNIPPET_MAX_LINE_CHARS].rstrip() + " ...", True

    start = max(0, best_index - OBSERVABLE_SNIPPET_CONTEXT_CHARS)
    end = min(len(line), best_index + len(best_term) + OBSERVABLE_SNIPPET_CONTEXT_CHARS)
    excerpt = line[start:end].strip()
    if start > 0:
        excerpt = "... " + excerpt
    if end < len(line):
        excerpt = excerpt + " ..."
    return excerpt, True


def _trim_observable_snippet(snippet: Any, item: dict[str, Any]) -> Any:
    if not isinstance(snippet, dict):
        return snippet
    text = str(snippet.get("text") or "")
    if not text:
        return snippet

    lines = text.splitlines() or [text]
    has_long_line = any(len(line) > OBSERVABLE_SNIPPET_MAX_LINE_CHARS for line in lines)
    if len(text) <= OBSERVABLE_SNIPPET_MAX_TOTAL_CHARS and not has_long_line:
        return snippet

    try:
        start_line = int(snippet.get("start_line") or snippet.get("focus_line") or 1)
    except (TypeError, ValueError):
        start_line = 1
    try:
        focus_line = int(snippet.get("focus_line") or start_line)
    except (TypeError, ValueError):
        focus_line = start_line

    focus_index = min(max(focus_line - start_line, 0), max(len(lines) - 1, 0))
    first_index = max(0, focus_index - OBSERVABLE_SNIPPET_CONTEXT_LINES)
    last_index = min(len(lines), focus_index + OBSERVABLE_SNIPPET_CONTEXT_LINES + 1)
    selected_lines = lines[first_index:last_index]
    terms = _observable_item_terms(item)
    cropped_lines: list[str] = []
    line_truncated = False
    for line in selected_lines:
        cropped, truncated = _crop_observable_line(line, terms)
        cropped_lines.append(cropped)
        line_truncated = line_truncated or truncated

    trimmed = dict(snippet)
    trimmed["text"] = "\n".join(cropped_lines)
    trimmed["start_line"] = start_line + first_index
    trimmed["focus_line"] = focus_line
    trimmed["truncated"] = True
    trimmed["original_length"] = len(text)
    trimmed["original_line_count"] = len(lines)
    trimmed["line_truncated"] = line_truncated
    return trimmed


def _trim_observable_text(value: str, item: dict[str, Any]) -> tuple[str, bool]:
    snippet = _trim_observable_snippet({"text": value, "start_line": 1, "focus_line": 1}, item)
    if not isinstance(snippet, dict):
        return value, False
    return str(snippet.get("text") or ""), bool(snippet.get("truncated"))


def _trim_observable_item_snippets(item: dict[str, Any]) -> dict[str, Any]:
    updated = dict(item)

    def trim_location(location: Any) -> Any:
        if not isinstance(location, dict):
            return location
        next_location = dict(location)
        if isinstance(next_location.get("snippet"), dict):
            next_location["snippet"] = _trim_observable_snippet(next_location["snippet"], updated)
        return next_location

    updated["location"] = trim_location(updated.get("location"))
    updated["primary_location"] = trim_location(updated.get("primary_location"))
    if isinstance(updated.get("snippet"), dict):
        updated["snippet"] = _trim_observable_snippet(updated["snippet"], updated)
    evidence_snippet = str(updated.get("evidence_snippet") or "")
    if evidence_snippet:
        trimmed, truncated = _trim_observable_text(evidence_snippet, updated)
        updated["evidence_snippet"] = trimmed
        if truncated:
            updated["evidence_snippet_truncated"] = True
            updated["evidence_snippet_original_length"] = len(evidence_snippet)
    return updated


def _intelligence_review_items(
    *,
    report: dict[str, Any],
    analysis: dict[str, Any],
    bucket: str,
    view: str,
    limit: int,
    offset: int,
    presentation_filters: bool = False,
    config: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    reviews = analysis.get("intelligence_reviews") or report.get("intelligence_reviews") or {}
    review = _lookup_bucket_value(reviews, bucket)
    if not isinstance(review, dict):
        return [], 0
    key = "selected" if view == "ai_selected" else "discarded"
    values = review.get(key)
    if not isinstance(values, list):
        return [], 0
    normalized = [item if isinstance(item, dict) else {"value": item} for item in values]
    if presentation_filters:
        normalized, _ = _filter_observable_items_for_presentation(bucket, normalized, report, config or RUNTIME)
    return normalized[offset : offset + limit], len(normalized)


def _hydrate_observable_item_paths(item: dict[str, Any], results_root: Path) -> dict[str, Any]:
    hydrated = dict(item)

    def hydrate_location(location: Any) -> Any:
        if not isinstance(location, dict):
            return location
        updated = dict(location)
        relative_path = str(updated.get("relative_path") or "").strip()
        path = str(updated.get("path") or "").strip()
        if relative_path and not path:
            target = _resolve_within(results_root, relative_path)
            updated["path"] = str(target)
        return updated

    hydrated["location"] = hydrate_location(hydrated.get("location"))
    hydrated["primary_location"] = hydrate_location(hydrated.get("primary_location"))
    source_path = str(hydrated.get("source_path") or "").strip()
    relative_source_path = str(hydrated.get("relative_path") or "").strip()
    if relative_source_path and not source_path:
        hydrated["source_path"] = str(_resolve_within(results_root, relative_source_path))
    return hydrated


def _embedded_artifact_catalog(report: dict[str, Any]) -> list[dict[str, Any]]:
    catalog = report.get("embedded_artifact_catalog", []) if isinstance(report, dict) else []
    return list(catalog) if isinstance(catalog, list) else []


def _resolve_catalog_item(catalog: list[dict[str, Any]], requested_relative_path: str) -> dict[str, Any] | None:
    normalized = requested_relative_path.strip()
    if not normalized:
        return None
    for item in catalog:
        if not isinstance(item, dict):
            continue
        candidate = str(item.get("relative_path") or "").strip()
        if candidate == normalized:
            return item
    return None


def _create_embedded_artifact_child_job(
    *,
    session,
    source_job: Job,
    project: Project,
    relative_path: str,
    inventory_item: dict[str, Any],
    enable_intelligence: bool = False,
) -> dict[str, Any]:
    results_root = Path(source_job.results_path or "")
    artifact_path = _resolve_within(results_root, relative_path)
    if not artifact_path.exists() or not artifact_path.is_file():
        raise HTTPException(status_code=404, detail="embedded_artifact_file_missing")

    artifact_name = str(inventory_item.get("name") or artifact_path.name)
    source_artifact_kind = str(inventory_item.get("source_artifact_kind") or "embedded_artifact")
    artifact_type_hint = str(inventory_item.get("artifact_type_hint") or "").strip() or None
    artifact_type = str(inventory_item.get("artifact_type") or artifact_type_hint or "").strip() or None
    type_label = str(inventory_item.get("type_label") or inventory_item.get("kind_label") or inventory_item.get("kind") or "Artefacto")

    project.updated_at = utcnow()
    storage = get_artifact_storage(RUNTIME)
    child_job = create_job(
        session,
        project=project,
        artifact_name=artifact_name,
        storage_path="pending://embedded-artifact",
        analysis_context=" | ".join(
            part
            for part in [
                f"{type_label} descubierta dentro del firmware {source_job.artifact_name}.",
                f"Ruta interna: {relative_path}.",
                (source_job.analysis_context or "").strip(),
            ]
            if part
        ),
        artifact_type_hint=artifact_type_hint,
        enable_external_tools=source_job.enable_external_tools,
        enable_intelligence=enable_intelligence,
        source_job_id=source_job.id,
        source_artifact_path=relative_path,
        source_artifact_kind=source_artifact_kind,
    )
    stored = storage.save_local_file(
        job_id=child_job.id,
        source_path=artifact_path,
        filename=artifact_path.name,
    )
    child_job.storage_path = stored.uri
    if artifact_type:
        child_job.artifact_type = artifact_type
    child_job.phase = "classified"
    child_job.status = "queued"

    add_event(
        session,
        job_id=source_job.id,
        kind="child_job_created",
        phase=source_job.phase,
        title="Revision manual de artefacto embebido lanzada",
        message=f"Se creó el job hijo {child_job.id} para revisar {relative_path}.",
        payload={
            "child_job_id": child_job.id,
            "source_artifact_kind": source_artifact_kind,
            "relative_path": relative_path,
        },
    )
    add_event(
        session,
        job_id=child_job.id,
        kind="job.classified",
        phase="classified",
        title="Clasificacion inicial",
        message=f"{type_label} embebida derivada desde firmware para revision individual.",
        payload={
            "artifact_type": artifact_type or artifact_type_hint,
            "source_artifact_kind": source_artifact_kind,
            "source_artifact_path": relative_path,
        },
    )
    add_event(
        session,
        job_id=child_job.id,
        kind="job.created",
        phase="queued",
        title="Job hijo registrado",
        message=f"Revision manual creada desde firmware {source_job.id}.",
        payload={
            "project_id": project.id,
            "source_job_id": source_job.id,
            "source_artifact_path": relative_path,
            "source_artifact_kind": source_artifact_kind,
        },
    )
    return serialize_job(child_job)


def _job_log_dir(job_id: str) -> Path:
    return Path(str(RUNTIME["storage"]["local_root"])).expanduser() / "job-logs" / job_id


def _project_results_dir(project_name: str) -> Path:
    scanner_config = load_scanner_config()["config"]
    results_root = Path(str(scanner_config["results_root"])).expanduser()
    return results_root / f"Project_{project_name}"


def _storage_cleanup_dir(storage_path: str | None) -> Path | None:
    if not storage_path:
        return None
    parsed = urlparse(storage_path)
    if parsed.scheme != "fs":
        return None
    source = Path(parsed.path)
    return source.parent


def _delete_path_tree(path: Path | None) -> None:
    if path is None:
        return
    shutil.rmtree(path, ignore_errors=True)


def _revoke_job_task(job: Job) -> tuple[bool, str | None]:
    if not job.celery_task_id:
        return True, None
    try:
        celery_app.control.revoke(job.celery_task_id, terminate=True, signal="SIGTERM", reply=True, timeout=5)
        return True, None
    except Exception as exc:
        return False, str(exc)


def _request_job_cancellation(session, job: Job, *, reason: str) -> bool:
    if job.status in TERMINAL_JOB_STATUSES:
        return False

    previous_phase = job.phase
    job.cancel_requested = True
    job.status = "cancelled"
    job.phase = "cancelled"
    job.finished_at = utcnow()
    add_event(
        session,
        job_id=job.id,
        kind="job.cancel_requested",
        phase=previous_phase,
        title="Cancelacion solicitada",
        message=reason,
    )
    revoked, error = _revoke_job_task(job)
    if not revoked:
        add_event(
            session,
            job_id=job.id,
            kind="job.cancel_revoke_failed",
            phase=previous_phase,
            title="No se pudo revocar la tarea Celery",
            message=error or "Error desconocido al revocar la tarea.",
            severity="warning",
        )
    add_event(
        session,
        job_id=job.id,
        kind="job.cancelled",
        phase="cancelled",
        title="Job cancelado",
        message="La operacion fue marcada como cancelada antes de permitir eliminacion.",
    )
    return True


def _extract_codex_summary_points(codex_summary: str | None) -> list[str]:
    if not codex_summary:
        return []
    points: list[str] = []
    for raw_line in codex_summary.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("- "):
            points.append(line[2:].strip())
        elif not points and line:
            points.append(line)
    deduped: list[str] = []
    seen: set[str] = set()
    for point in points:
        if point and point not in seen:
            seen.add(point)
            deduped.append(point)
    return deduped[:8]


def _build_fallback_analysis(job: Job) -> dict[str, Any]:
    run_log_path = _job_log_dir(job.id) / "run.log"
    summary_points = _extract_codex_summary_points(job.codex_summary)
    analysis_context = (job.analysis_context or "").strip()
    limitations = [
        "El job no dejo analysis.json persistido; se genero una vista de respaldo desde el estado del job."
    ]
    if not job.final_report_path:
        limitations.append("No existe report.json persistido para esta corrida.")
    if job.error_message:
        limitations.append(job.error_message)
    if job.status == "failed":
        limitations.append("El lane termino en estado failed antes de completar la persistencia final.")

    highlights = [{"summary": point} for point in summary_points]
    if not highlights:
        highlights.append(
            {
                "summary": (
                    "La corrida no dejo una sintesis persistida. Revisa run.log para entender la ultima fase ejecutada."
                )
            }
        )

    interesting_files: list[dict[str, str]] = []
    if run_log_path.exists():
        interesting_files.append(
            {
                "path": str(run_log_path),
                "category": "run_log",
                "reason": "Registro completo del proceso, util para depuracion manual del job fallido.",
            }
        )

    analysis = {
        "identity": {
            "artifact_class": job.artifact_type or job.artifact_type_hint or "unknown",
            "vendor": None,
            "product_family": None,
            "model": None,
            "purpose": "failed_job_review",
            "label": job.artifact_name,
            "confidence": "low",
            "classification": "unknown",
            "rationale": (
                "La plataforma no encontro analysis.json/report.json persistidos para este job; "
                "se muestra una sintesis de respaldo basada en el estado del job y run.log."
            ),
            "supporting_evidence": (
                [{"type": "user_context", "value": analysis_context}] if analysis_context else []
            ),
            "external_references": [],
        },
        "analysis_context": analysis_context or None,
        "highlights": highlights,
        "interesting_files": interesting_files,
        "network_indicators": {"domains": [], "ips": [], "urls": [], "api_endpoints": []},
        "secrets_report": {"count": 0, "items": []},
        "findings_report": [],
        "owasp_mobile_top_10_2024": {"categories": []},
        "limitations": limitations,
        "external_references": [],
        "failure_context": {
            "status": job.status,
            "phase": job.phase,
            "error_message": job.error_message,
            "run_log_path": str(run_log_path) if run_log_path.exists() else None,
        },
        "raw_codex_summary": job.codex_summary or "",
    }
    try:
        from scanner_mcp.analysis import build_agent_summary_card

        report = {
            "artifact": {
                "path": job.storage_path,
                "type": job.artifact_type or job.artifact_type_hint or "unknown",
                "project_name": job.project_name,
                "artifact_name": job.artifact_name,
                "analysis_context": job.analysis_context,
            },
            "scan": {
                "status": "error" if job.status == "failed" else job.status,
                "tools_used": [],
                "errors": ([job.error_message] if job.error_message else []),
            },
            "findings": {
                "domains": [],
                "ips": [],
                "urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
                "vulnerabilities": [],
            },
        }
        analysis["agent_summary_card"] = build_agent_summary_card(
            report,
            analysis,
            run_dir=run_log_path.parent,
        )
    except Exception:
        analysis["agent_summary_card"] = {
            "title": job.artifact_name,
            "status": job.status,
            "generated_at": None,
            "narrative": (
                "La corrida no dejó resultados finales persistidos. Esta vista de respaldo resume el estado del job y "
                "apunta a run.log como fuente principal para reconstruir la última fase ejecutada."
            ),
            "coverage": {
                "analyzed": ["Se reconstruyó una vista mínima del estado del job."],
                "not_analyzed": ["No existe analysis.json/report.json final para esta corrida."],
                "status_note": "Cobertura de respaldo generada por la API.",
            },
            "evidence_summary": {"findings_count": 0, "secrets_count": 0},
            "limitations": limitations,
            "artifact_scope": "failed_job_review",
            "source": "fallback",
        }
    return analysis


def _build_fallback_report(job: Job) -> dict[str, Any]:
    analysis = _build_fallback_analysis(job)
    run_log_path = _job_log_dir(job.id) / "run.log"
    errors: list[str] = []
    if job.error_message:
        errors.append(job.error_message)
    elif job.status == "failed":
        errors.append("El lane termino en estado failed sin persistir resultados finales.")

    notes = [
        "Reporte de respaldo generado por la API porque no existe report.json persistido para este job."
    ]
    if run_log_path.exists():
        notes.append(f"Usa run.log para reconstruir la ultima fase ejecutada: {run_log_path}")

    return {
        "run_id": None,
        "artifact": {
            "path": job.storage_path,
            "type": job.artifact_type or job.artifact_type_hint or "unknown",
            "project_name": job.project_name,
            "app_name": job.artifact_name,
            "package": None,
            "analysis_context": job.analysis_context,
        },
        "scan": {
            "status": "error" if job.status == "failed" else job.status,
            "ok": False,
            "tools_used": [],
            "notes": notes,
            "errors": errors,
        },
        "findings": {
            "domains": [],
            "ips": [],
            "urls": [],
            "repo_urls": [],
            "api_endpoints": [],
            "candidate_secrets": [],
            "decoded_hits": [],
            "vulnerabilities": [],
        },
        "artifacts": {
            "run_log_path": str(run_log_path) if run_log_path.exists() else None,
        },
        "raw_results": {},
        "summary": {
            "domains_count": 0,
            "ips_count": 0,
            "urls_count": 0,
            "repo_urls_count": 0,
            "api_endpoints_count": 0,
            "candidate_secrets_count": 0,
            "decoded_hits_count": 0,
            "vulnerabilities_count": 0,
            "vulnerabilities_by_severity": {"high": 0, "medium": 0, "low": 0},
            "embedded_elfs_discovered": 0,
            "embedded_elfs_analyzed": 0,
        },
        "analysis": analysis,
    }


def _register_uploaded_job(
    session,
    *,
    project: Project,
    artifact: UploadFile,
    analysis_context: str | None,
    artifact_type_hint: str | None,
    auto_analyze_embedded_artifacts: bool,
    enable_external_tools: bool | None,
    enable_intelligence: bool,
) -> dict[str, Any]:
    storage = get_artifact_storage(RUNTIME)
    project.updated_at = utcnow()
    job = create_job(
        session,
        project=project,
        artifact_name=artifact.filename or "artifact.bin",
        storage_path="pending://upload",
        analysis_context=analysis_context,
        artifact_type_hint=artifact_type_hint,
        auto_analyze_embedded_artifacts=auto_analyze_embedded_artifacts,
        enable_external_tools=False,
        enable_intelligence=enable_intelligence,
    )
    stored = storage.save_upload(job_id=job.id, filename=artifact.filename or "artifact.bin", stream=artifact.file)
    job.storage_path = stored.uri
    if stored.local_path:
        inferred_type, inferred_lane = infer_artifact_type(
            stored.local_path,
            artifact_type_hint,
            analysis_context,
        )
        resolved_enable_external_tools = (
            bool(enable_external_tools)
            if enable_external_tools is not None
            else _global_external_tools_enabled(inferred_type)
        )
        job.artifact_type = inferred_type
        job.enable_external_tools = resolved_enable_external_tools
        job.phase = "classified"
        add_event(
            session,
            job_id=job.id,
            kind="job.classified",
            phase="classified",
            title="Clasificacion inicial",
            message=f"Deteccion temprana: {inferred_type} mediante {inferred_lane}.",
            payload={
                "artifact_type": inferred_type,
                "lane_name": inferred_lane,
                "analysis_context": analysis_context,
                "auto_analyze_embedded_artifacts": auto_analyze_embedded_artifacts,
                "enable_external_tools": resolved_enable_external_tools,
                "enable_intelligence": enable_intelligence,
            },
        )
    elif enable_external_tools is not None:
        job.enable_external_tools = bool(enable_external_tools)
    add_event(
        session,
        job_id=job.id,
            kind="job.created",
            phase="queued",
            title="Job registrado",
            message=f"Artefacto {job.artifact_name} cargado correctamente.",
            payload={
                "storage_path": job.storage_path,
                "project_id": project.id,
                "analysis_context": analysis_context,
                "auto_analyze_embedded_artifacts": auto_analyze_embedded_artifacts,
                "enable_external_tools": job.enable_external_tools,
                "enable_intelligence": job.enable_intelligence,
            },
        )
    return serialize_job(job)


@app.get("/api/v1/health")
def healthcheck() -> dict[str, Any]:
    return {
        "ok": True,
        "platform_config_path": load_platform_config()["path"],
        "agents": list_project_agents(),
    }


@app.post("/api/v1/projects", response_model=ProjectResponse)
def create_project(payload: ProjectCreateRequest) -> dict[str, Any]:
    normalized_name = payload.name.strip()
    if not normalized_name:
        raise HTTPException(status_code=400, detail="project_name_required")
    with session_scope() as session:
        if session.scalar(select(Project).where(Project.name == normalized_name)):
            raise HTTPException(status_code=409, detail="project_name_taken")
        project = create_project_record(session, name=normalized_name, description=payload.description)
        return {"project": _project_summary(session, project)}


@app.get("/api/v1/projects", response_model=ProjectCollectionResponse)
def list_projects() -> dict[str, Any]:
    with session_scope() as session:
        return {"items": summarize_projects(session)}


@app.get("/api/v1/projects/{project_id}", response_model=ProjectResponse)
def get_project(project_id: str) -> dict[str, Any]:
    with session_scope() as session:
        project = get_project_record(session, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="project_not_found")
        return {"project": _project_summary(session, project)}


@app.put("/api/v1/projects/{project_id}", response_model=ProjectResponse)
def update_project(project_id: str, payload: ProjectUpdateRequest) -> dict[str, Any]:
    with session_scope() as session:
        project = get_project_record(session, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="project_not_found")
        if payload.name is not None:
            normalized_name = payload.name.strip()
            if not normalized_name:
                raise HTTPException(status_code=400, detail="project_name_required")
            existing = session.scalar(select(Project).where(Project.name == normalized_name, Project.id != project_id))
            if existing:
                raise HTTPException(status_code=409, detail="project_name_taken")
            project.name = normalized_name
        if payload.description is not None:
            project.description = payload.description.strip()
        project.updated_at = utcnow()
        session.flush()
        return {"project": _project_summary(session, project)}


@app.delete("/api/v1/projects/{project_id}")
def delete_project(project_id: str) -> dict[str, Any]:
    cleanup_paths: set[Path] = set()
    deleted_job_ids: list[str] = []

    with session_scope() as session:
        project = get_project_record(session, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="project_not_found")

        jobs = session.scalars(select(Job).where(Job.project_id == project_id).order_by(Job.created_at.desc())).all()
        cleanup_paths.add(_project_results_dir(project.name))

        active_jobs = [job for job in jobs if job.status in ACTIVE_JOB_STATUSES]
        if active_jobs:
            cancelled_job_ids: list[str] = []
            for job in active_jobs:
                if _request_job_cancellation(
                    session,
                    job,
                    reason="Se solicito eliminar el proyecto; primero se cancela el job activo para evitar tareas huerfanas.",
                ):
                    cancelled_job_ids.append(job.id)
            session.flush()
            return JSONResponse(
                status_code=409,
                content={
                    "detail": {
                    "reason": "project_has_active_jobs",
                    "message": "El proyecto tiene jobs activos. Se solicito su cancelacion; espera unos segundos y vuelve a eliminar.",
                    "active_job_ids": [job.id for job in active_jobs],
                    "cancelled_job_ids": cancelled_job_ids,
                    }
                },
            )

        for job in jobs:
            deleted_job_ids.append(job.id)
            if job.results_path:
                cleanup_paths.add(Path(job.results_path))
            storage_dir = _storage_cleanup_dir(job.storage_path)
            if storage_dir is not None:
                cleanup_paths.add(storage_dir)
            cleanup_paths.add(_job_log_dir(job.id))
            cleanup_paths.add(_project_results_dir(job.project_name))
            session.delete(job)

        session.delete(project)

    for path in sorted(cleanup_paths, key=lambda item: len(str(item)), reverse=True):
        _delete_path_tree(path)

    return {
        "ok": True,
        "deleted_project_id": project_id,
        "deleted_jobs": len(deleted_job_ids),
        "deleted_job_ids": deleted_job_ids,
    }


@app.get("/api/v1/projects/{project_id}/jobs", response_model=JobCollectionResponse)
def list_project_jobs(project_id: str) -> dict[str, Any]:
    with session_scope() as session:
        project = get_project_record(session, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="project_not_found")
        jobs = session.scalars(select(Job).where(Job.project_id == project_id).order_by(Job.created_at.desc())).all()
        return {"items": [serialize_job(job) for job in jobs]}


@app.post("/api/v1/projects/{project_id}/jobs", response_model=JobCreateResponse)
async def create_project_scan_job(
    project_id: str,
    analysis_context: str | None = Form(default=None),
    artifact_type_hint: str | None = Form(default=None),
    auto_analyze_embedded_artifacts: bool = Form(default=False),
    enable_external_tools: bool | None = Form(default=None),
    enable_intelligence: bool = Form(default=False),
    artifact: UploadFile = File(...),
) -> dict[str, Any]:
    with session_scope() as session:
        project = get_project_record(session, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="project_not_found")
        serialized = _register_uploaded_job(
            session,
            project=project,
            artifact=artifact,
            analysis_context=analysis_context,
            artifact_type_hint=artifact_type_hint,
            auto_analyze_embedded_artifacts=auto_analyze_embedded_artifacts,
            enable_external_tools=enable_external_tools,
            enable_intelligence=enable_intelligence,
        )
    _enqueue_job(serialized["id"])
    return {"job": serialized}


@app.post("/api/v1/jobs", response_model=JobCreateResponse)
async def create_scan_job_legacy(
    project_name: str = Form(...),
    analysis_context: str | None = Form(default=None),
    artifact_type_hint: str | None = Form(default=None),
    auto_analyze_embedded_artifacts: bool = Form(default=False),
    enable_external_tools: bool | None = Form(default=None),
    enable_intelligence: bool = Form(default=False),
    artifact: UploadFile = File(...),
) -> dict[str, Any]:
    cleaned_project = project_name.strip()
    if not cleaned_project:
        raise HTTPException(status_code=400, detail="project_name_required")
    with session_scope() as session:
        project = ensure_project(session, name=cleaned_project, description="")
        serialized = _register_uploaded_job(
            session,
            project=project,
            artifact=artifact,
            analysis_context=analysis_context,
            artifact_type_hint=artifact_type_hint,
            auto_analyze_embedded_artifacts=auto_analyze_embedded_artifacts,
            enable_external_tools=enable_external_tools,
            enable_intelligence=enable_intelligence,
        )
    _enqueue_job(serialized["id"])
    return {"job": serialized}


@app.get("/api/v1/jobs", response_model=JobCollectionResponse)
def list_jobs() -> dict[str, Any]:
    with session_scope() as session:
        jobs = session.scalars(select(Job).order_by(Job.created_at.desc())).all()
        return {"items": [serialize_job(job) for job in jobs]}


@app.get("/api/v1/jobs/{job_id}")
def get_job(job_id: str) -> dict[str, Any]:
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        return serialize_job(job)


@app.get("/api/v1/jobs/{job_id}/events", response_model=JobEventCollectionResponse)
def get_job_events(job_id: str, tail: int | None = Query(default=None, ge=1, le=5000)) -> dict[str, Any]:
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        if tail:
            events = list(
                reversed(
                    session.scalars(
                        select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.sequence.desc()).limit(tail)
                    ).all()
                )
            )
        else:
            events = session.scalars(
                select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.sequence.asc())
            ).all()
        return {"items": [serialize_event(event) for event in events]}


@app.post("/api/v1/jobs/{job_id}/cancel")
def cancel_job(job_id: str) -> dict[str, Any]:
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        if job.status in TERMINAL_JOB_STATUSES:
            return {"job": serialize_job(job)}

        _request_job_cancellation(
            session,
            job,
            reason="Se solicito detener el job y revocar la tarea en ejecucion.",
        )
        session.flush()
        return {"job": serialize_job(job)}


@app.post("/api/v1/jobs/{job_id}/retry", response_model=JobCreateResponse)
def retry_job(job_id: str) -> dict[str, Any]:
    with session_scope() as session:
        source = session.get(Job, job_id)
        if not source:
            raise HTTPException(status_code=404, detail="job_not_found")
        project = source.project or (session.get(Project, source.project_id) if source.project_id else None)
        if project is None:
            project = ensure_project(session, name=source.project_name, description="")
        project.updated_at = utcnow()
        job = create_job(
            session,
            project=project,
            artifact_name=source.artifact_name,
            storage_path=source.storage_path,
            analysis_context=source.analysis_context,
            artifact_type_hint=source.artifact_type_hint,
            auto_analyze_embedded_artifacts=source.auto_analyze_embedded_artifacts,
            enable_external_tools=source.enable_external_tools,
            enable_intelligence=source.enable_intelligence,
            retry_of_job_id=source.id,
            source_job_id=source.source_job_id,
            source_artifact_path=source.source_artifact_path,
            source_artifact_kind=source.source_artifact_kind,
        )
        add_event(
            session,
            job_id=job.id,
            kind="job.created",
            phase="queued",
            title="Retry creado",
            message=f"Nuevo job a partir de {source.id}.",
            payload={"retry_of_job_id": source.id, "project_id": project.id},
        )
        serialized = serialize_job(job)
    _enqueue_job(serialized["id"])
    return {"job": serialized}


@app.post("/api/v1/jobs/{job_id}/firmware-apks/review", response_model=JobCreateResponse)
def create_firmware_apk_review_job(job_id: str, payload: EmbeddedApkReviewRequest) -> dict[str, Any]:
    requested_relative_path = payload.apk_relative_path.strip()
    if not requested_relative_path:
        raise HTTPException(status_code=400, detail="apk_relative_path_required")

    with session_scope() as session:
        source_job = session.get(Job, job_id)
        if not source_job:
            raise HTTPException(status_code=404, detail="job_not_found")
        if (source_job.artifact_type or source_job.artifact_type_hint) != "firmware":
            raise HTTPException(status_code=400, detail="job_is_not_firmware")
        if not source_job.results_path:
            raise HTTPException(status_code=409, detail="results_not_available")

        project = source_job.project or (session.get(Project, source_job.project_id) if source_job.project_id else None)
        if project is None:
            project = ensure_project(session, name=source_job.project_name, description="")

        report = _load_job_report(source_job)
        apk_inventory = report.get("apk_inventory", []) if isinstance(report, dict) else []
        if not isinstance(apk_inventory, list):
            apk_inventory = []
        inventory_item = next(
            (
                item
                for item in apk_inventory
                if isinstance(item, dict) and str(item.get("relative_path") or "").strip() == requested_relative_path
            ),
            None,
        )
        if inventory_item is None:
            raise HTTPException(status_code=404, detail="embedded_apk_not_found")
        if not bool(inventory_item.get("reviewable")):
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "embedded_apk_not_reviewable",
                    "reason": inventory_item.get("exclusion_reason") or "apk_excluded_from_review",
                },
            )

        results_root = Path(source_job.results_path)
        apk_path = _resolve_within(results_root, requested_relative_path)
        if not apk_path.exists() or not apk_path.is_file():
            raise HTTPException(status_code=404, detail="embedded_apk_file_missing")

        project.updated_at = utcnow()
        storage = get_artifact_storage(RUNTIME)
        child_job = create_job(
            session,
            project=project,
            artifact_name=str(inventory_item.get("name") or apk_path.name),
            storage_path="pending://embedded-apk",
            analysis_context=" | ".join(
                part
                for part in [
                    f"APK descubierta dentro del firmware {source_job.artifact_name}.",
                    f"Ruta interna: {requested_relative_path}.",
                    (source_job.analysis_context or "").strip(),
                ]
                if part
            ),
            artifact_type_hint="apk",
            enable_external_tools=source_job.enable_external_tools,
            enable_intelligence=payload.enable_intelligence,
            source_job_id=source_job.id,
            source_artifact_path=requested_relative_path,
            source_artifact_kind="embedded_apk",
        )
        stored = storage.save_local_file(
            job_id=child_job.id,
            source_path=apk_path,
            filename=apk_path.name,
        )
        child_job.storage_path = stored.uri
        child_job.artifact_type = "apk"
        child_job.phase = "classified"
        child_job.status = "queued"

        add_event(
            session,
            job_id=source_job.id,
            kind="child_job_created",
            phase=source_job.phase,
            title="Revision manual de APK lanzada",
            message=f"Se creo el job hijo {child_job.id} para revisar {requested_relative_path}.",
            payload={
                "child_job_id": child_job.id,
                "apk_relative_path": requested_relative_path,
                "enable_intelligence": payload.enable_intelligence,
            },
        )
        add_event(
            session,
            job_id=child_job.id,
            kind="job.classified",
            phase="classified",
            title="Clasificacion inicial",
            message="La APK embebida se derivó desde un firmware Android y se enviará al lane APK.",
            payload={"artifact_type": "apk", "lane_name": "apk_static_analysis"},
        )
        add_event(
            session,
            job_id=child_job.id,
            kind="job.created",
            phase="queued",
            title="Job hijo registrado",
            message=f"Revision APK creada desde firmware {source_job.id}.",
            payload={
                "project_id": project.id,
                "source_job_id": source_job.id,
                "source_artifact_path": requested_relative_path,
                "source_artifact_kind": "embedded_apk",
            },
        )
        serialized = serialize_job(child_job)

    _enqueue_job(serialized["id"])
    return {"job": serialized}


@app.post("/api/v1/jobs/{job_id}/firmware-artifacts/review", response_model=JobCreateResponse)
def create_firmware_artifact_review_job(job_id: str, payload: EmbeddedArtifactReviewRequest) -> dict[str, Any]:
    requested_relative_path = payload.relative_path.strip()
    if not requested_relative_path:
        raise HTTPException(status_code=400, detail="relative_path_required")

    with session_scope() as session:
        source_job = session.get(Job, job_id)
        if not source_job:
            raise HTTPException(status_code=404, detail="job_not_found")
        if (source_job.artifact_type or source_job.artifact_type_hint) != "firmware":
            raise HTTPException(status_code=400, detail="job_is_not_firmware")
        if not source_job.results_path:
            raise HTTPException(status_code=409, detail="results_not_available")

        project = source_job.project or (session.get(Project, source_job.project_id) if source_job.project_id else None)
        if project is None:
            project = ensure_project(session, name=source_job.project_name, description="")

        report = _load_job_report(source_job)
        catalog = _embedded_artifact_catalog(report)
        inventory_item = _resolve_catalog_item(catalog, requested_relative_path)
        if inventory_item is None:
            raise HTTPException(status_code=404, detail="embedded_artifact_not_found")
        if not bool(inventory_item.get("manual_review_available", True)):
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "embedded_artifact_not_reviewable",
                    "reason": inventory_item.get("manual_review_reason") or "manual_review_disabled",
                },
            )

        serialized = _create_embedded_artifact_child_job(
            session=session,
            source_job=source_job,
            project=project,
            relative_path=requested_relative_path,
            inventory_item=inventory_item,
            enable_intelligence=payload.enable_intelligence,
        )

    _enqueue_job(serialized["id"])
    return {"job": serialized}


@app.get("/api/v1/jobs/{job_id}/report")
def get_job_report(job_id: str, compact: bool = True, presentation_filters: bool = False) -> Any:
    job = _get_job(job_id)
    if compact and not presentation_filters:
        payload = _load_cached_compact_payload(
            job.final_report_path,
            cache_filename="report.compact.json",
            compact_builder=compact_report_payload,
        )
        if payload:
            return JSONResponse(payload)
    payload = load_json_file(job.final_report_path)
    if not payload:
        payload = _build_fallback_report(job)
    if presentation_filters and isinstance(payload, dict):
        payload = _apply_presentation_filters_to_payload(payload, RUNTIME)
    if compact and isinstance(payload, dict):
        payload = compact_report_payload(payload)
    return JSONResponse(payload)


@app.get("/api/v1/jobs/{job_id}/analysis")
def get_job_analysis(job_id: str, compact: bool = True, presentation_filters: bool = False) -> Any:
    job = _get_job(job_id)
    if compact and not presentation_filters:
        payload = _load_cached_compact_payload(
            job.final_analysis_path,
            cache_filename="analysis.compact.json",
            compact_builder=compact_analysis_payload,
        )
        if payload:
            return JSONResponse(payload)
    payload = load_json_file(job.final_analysis_path)
    if not payload:
        report = load_json_file(job.final_report_path)
        payload = report.get("analysis", {}) if report else {}
    if not payload:
        payload = _build_fallback_analysis(job)
    if presentation_filters and isinstance(payload, dict):
        payload = _apply_presentation_filters_to_payload(payload, RUNTIME)
    if compact and isinstance(payload, dict):
        payload = compact_analysis_payload(payload)
    return JSONResponse(payload)


@app.get("/api/v1/jobs/{job_id}/artifacts", response_model=ArtifactCollectionResponse)
def get_job_artifacts(job_id: str) -> dict[str, Any]:
    job = _get_job(job_id)
    if job.results_path:
        return _limited_artifact_collection(Path(job.results_path))
    log_dir = _job_log_dir(job.id)
    if log_dir.exists():
        return _limited_artifact_collection(log_dir)
    return {"items": [], "truncated": False, "limit": ARTIFACT_TREE_LIMIT}


@app.get("/api/v1/jobs/{job_id}/artifacts/content", response_model=ArtifactContentResponse)
def get_job_artifact_content(job_id: str, path: str) -> dict[str, Any]:
    job = _get_job(job_id)
    base_dir = Path(job.results_path) if job.results_path else _job_log_dir(job.id)
    if not base_dir.exists():
        raise HTTPException(status_code=404, detail="artifacts_not_available")
    try:
        return read_result_file(base_dir, path)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="artifact_not_found")
    except ValueError:
        raise HTTPException(status_code=400, detail="artifact_path_outside_results")


@app.get("/api/v1/jobs/{job_id}/artifacts/search", response_model=ArtifactSearchResponse)
def search_job_artifacts(job_id: str, q: str) -> dict[str, Any]:
    job = _get_job(job_id)
    base_dir = Path(job.results_path) if job.results_path else _job_log_dir(job.id)
    if not base_dir.exists():
        raise HTTPException(status_code=404, detail="artifacts_not_available")
    return {"query": q, "items": search_result_files(base_dir, q)}


@app.get("/api/v1/jobs/{job_id}/observables/{bucket}", response_model=ObservableBucketResponse)
def get_job_observable_bucket(
    job_id: str,
    bucket: str,
    view: str = "cleaned",
    limit: int = 100,
    offset: int = 0,
    presentation_filters: bool = False,
) -> dict[str, Any]:
    normalized_bucket = bucket.strip().lower()
    normalized_view = view.strip().lower()
    if normalized_bucket not in OBSERVABLE_BUCKET_KEYS:
        raise HTTPException(status_code=400, detail="invalid_observable_bucket")
    if normalized_view not in OBSERVABLE_VIEWS:
        raise HTTPException(status_code=400, detail="invalid_observable_view")
    safe_limit = min(max(int(limit), 1), 500)
    safe_offset = max(int(offset), 0)

    job = _get_job(job_id)
    if not job.results_path:
        raise HTTPException(status_code=404, detail="results_not_available")
    results_root = Path(job.results_path)
    if not results_root.exists():
        raise HTTPException(status_code=404, detail="results_not_available")

    report = _load_job_report(job)
    analysis = _load_job_analysis(job)
    source_path = _observable_path_from_payloads(
        report=report,
        analysis=analysis,
        bucket=normalized_bucket,
        view=normalized_view,
        results_root=results_root,
    )
    if normalized_view in {"ai_selected", "ai_discarded"}:
        items, total = _intelligence_review_items(
            report=report,
            analysis=analysis,
            bucket=normalized_bucket,
            view=normalized_view,
            limit=safe_limit,
            offset=safe_offset,
            presentation_filters=presentation_filters,
            config=RUNTIME,
        )
    else:
        if presentation_filters and normalized_view == "cleaned":
            items, total, _ = _read_jsonl_filtered_window(
                source_path,
                bucket=normalized_bucket,
                report=report,
                config=RUNTIME,
                limit=safe_limit,
                offset=safe_offset,
            )
        else:
            items, total = _read_jsonl_window(source_path, limit=safe_limit, offset=safe_offset)
    items = [_trim_observable_item_snippets(_hydrate_observable_item_paths(item, results_root)) for item in items]

    return {
        "bucket": normalized_bucket,
        "view": normalized_view,
        "path": str(source_path) if source_path else None,
        "relative_path": _relative_to_root(results_root, source_path) if source_path else None,
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
        "items": items,
    }


@app.delete("/api/v1/jobs/{job_id}")
def delete_job(job_id: str) -> dict[str, Any]:
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        if job.status in ACTIVE_JOB_STATUSES:
            _request_job_cancellation(
                session,
                job,
                reason="Se solicito eliminar el job; primero se cancela para evitar procesos huerfanos.",
            )
            session.flush()
            return JSONResponse(
                status_code=409,
                content={
                    "detail": {
                    "reason": "job_cancel_required_before_delete",
                    "message": "El job estaba activo. Se solicito su cancelacion; espera unos segundos y vuelve a eliminar.",
                    "job_id": job.id,
                    "status": job.status,
                    }
                },
            )
        results_path = job.results_path
        storage_path = job.storage_path
        session.delete(job)
    if results_path:
        _delete_path_tree(Path(results_path))
    _delete_path_tree(_storage_cleanup_dir(storage_path))
    _delete_path_tree(_job_log_dir(job_id))
    return {"ok": True, "deleted_job_id": job_id}


@app.get("/api/v1/settings/scanner", response_model=DocumentResponse)
def get_scanner_settings() -> dict[str, Any]:
    return read_named_config("scanner")


@app.put("/api/v1/settings/scanner", response_model=DocumentResponse)
def update_scanner_settings(payload: DocumentUpdateRequest) -> dict[str, Any]:
    return write_named_config("scanner", payload.content)


@app.get("/api/v1/settings/mobsf", response_model=DocumentResponse)
def get_mobsf_settings() -> dict[str, Any]:
    return read_named_config("mobsf")


@app.put("/api/v1/settings/mobsf", response_model=DocumentResponse)
def update_mobsf_settings(payload: DocumentUpdateRequest) -> dict[str, Any]:
    return write_named_config("mobsf", payload.content)


@app.get("/api/v1/settings/platform", response_model=DocumentResponse)
def get_platform_settings() -> dict[str, Any]:
    return read_named_config("platform")


@app.put("/api/v1/settings/platform", response_model=DocumentResponse)
def update_platform_settings(payload: DocumentUpdateRequest) -> dict[str, Any]:
    global RUNTIME
    document = write_named_config("platform", payload.content)
    RUNTIME = load_platform_config()["config"]
    return document


@app.get("/api/v1/settings/tools", response_model=DocumentResponse)
def get_tools_settings() -> dict[str, Any]:
    document = read_tools_document()
    return {
        "name": "tools",
        "path": document["path"],
        "kind": document["kind"],
        "content": document["content"],
    }


@app.put("/api/v1/settings/tools", response_model=DocumentResponse)
def update_tools_settings(payload: DocumentUpdateRequest) -> dict[str, Any]:
    global RUNTIME
    document = write_tools_document(payload.content)
    RUNTIME = load_platform_config()["config"]
    return {
        "name": "tools",
        "path": document["path"],
        "kind": "yaml",
        "content": document["content"],
    }


@app.put("/api/v1/settings/external-tools/{tool_name}")
def update_external_tool_setting(tool_name: str, payload: ExternalToolUpdateRequest) -> dict[str, Any]:
    global RUNTIME
    try:
        result = set_external_tool_enabled(tool_name, payload.enabled)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    RUNTIME = load_platform_config()["config"]
    return {"tool": result}


@app.get("/api/v1/settings/skills")
def get_skills_index() -> dict[str, Any]:
    return {"items": list_skills(), "agents": list_project_agents()}


@app.get("/api/v1/runtime/overview")
def get_runtime_overview() -> dict[str, Any]:
    return runtime_overview(RUNTIME)


@app.get("/api/v1/settings/skills/{skill_name}", response_model=SkillDocumentResponse)
def get_skill_document(skill_name: str) -> dict[str, Any]:
    return read_skill(skill_name)


@app.put("/api/v1/settings/skills/{skill_name}", response_model=SkillDocumentResponse)
def update_skill_document(skill_name: str, payload: SkillUpdateRequest) -> dict[str, Any]:
    return write_skill(skill_name, skill_md=payload.skill_md, references=payload.references)


@app.websocket("/api/v1/jobs/{job_id}/events")
async def stream_job_events(websocket: WebSocket, job_id: str) -> None:
    await websocket.accept()
    last_sequence = 0
    try:
        while True:
            with session_scope() as session:
                if not session.get(Job, job_id):
                    await websocket.send_json({"error": "job_not_found"})
                    break
                events = session.scalars(
                    select(JobEvent)
                    .where(JobEvent.job_id == job_id, JobEvent.sequence > last_sequence)
                    .order_by(JobEvent.sequence.asc())
                ).all()
                for event in events:
                    last_sequence = event.sequence
                    await websocket.send_json(serialize_event(event))
            await asyncio.sleep(float(RUNTIME["worker"]["event_poll_seconds"]))
    except WebSocketDisconnect:
        return
