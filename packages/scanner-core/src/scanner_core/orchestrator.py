from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from scanner_core.codex_runner import run_codex_agent_summary, run_codex_summary
from scanner_core.classifier import classify_artifact_context
from scanner_core.intelligence_runner import run_intelligence_pipeline
from scanner_core.legacy import LANE_TOOLS, infer_artifact_type, run_legacy_analysis
from scanner_core.result_payloads import compact_analysis_payload, compact_report_payload
from scanner_core.types import AnalysisOutcome, EventSink, JobRuntimeSpec

CLEAN_OBSERVABLE_BUCKETS = ("domains", "urls", "endpoints")
PREFILTER_REVIEW_BUCKETS = ("domains", "urls", "endpoints", "ips", "secrets")
PREFILTER_SKIPPED_BUCKETS = ("domains", "urls", "endpoints", "ips")


def _planned_tools_for_job(artifact_type: str, *, enable_external_tools: bool) -> list[str]:
    tools = list(LANE_TOOLS.get(artifact_type if artifact_type in LANE_TOOLS else "binary", []))
    if artifact_type == "apk" and not enable_external_tools:
        tools = [tool_name for tool_name in tools if tool_name != "mobsf"]
    return tools


def infer_job_artifact_type(
    artifact_path: Path,
    artifact_type_hint: str | None = None,
    analysis_context: str | None = None,
) -> tuple[str, str]:
    return infer_artifact_type(artifact_path, artifact_type_hint, analysis_context)


def _rewrite_report_with_analysis_context(
    report: dict[str, Any],
    *,
    analysis_context: str | None,
    persisted_dir: Path | None,
    report_path: Path | None,
) -> Path | None:
    cleaned_context = str(analysis_context or "").strip()
    if not cleaned_context:
        return Path(str(report.get("artifacts", {}).get("analysis_json_path"))) if report.get("artifacts", {}).get("analysis_json_path") else None

    artifact = report.setdefault("artifact", {})
    artifact["analysis_context"] = cleaned_context
    context_hint = classify_artifact_context(cleaned_context)
    if context_hint:
        artifact["analysis_context_hint"] = context_hint

    analysis_json_path = None
    if persisted_dir:
        analysis_json_path = _persist_analysis_snapshot(report, persisted_dir)

    if report_path:
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
    return analysis_json_path


def _persist_analysis_snapshot(report: dict[str, Any], persisted_dir: Path) -> Path:
    from scanner_mcp.analysis import persist_analysis_outputs

    artifacts = report.setdefault("artifacts", {})
    paths = persist_analysis_outputs(persisted_dir, report)
    artifacts["analysis_json_path"] = paths["analysis_json_path"]
    artifacts["analysis_md_path"] = paths["analysis_md_path"]
    return Path(paths["analysis_json_path"])


def _persist_intelligence_artifacts(
    report: dict[str, Any],
    persisted_dir: Path,
) -> dict[str, str]:
    artifacts = report.setdefault("artifacts", {})
    written: dict[str, str] = {}
    intelligence_root = persisted_dir / "ai-results" / "intelligence"
    intelligence_root.mkdir(parents=True, exist_ok=True)
    review_paths: dict[str, str] = {}
    reviews = report.get("intelligence_reviews", {}) or {}
    for category, payload in reviews.items():
        path = intelligence_root / f"{category}.json"
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=True), encoding="utf-8")
        artifacts[f"intelligence_{category}_path"] = str(path)
        written[f"{category}_json_path"] = str(path)
        review_paths[category] = str(path)
    summary = report.get("intelligence_summary", {}) or {}
    if summary:
        summary_json_path = intelligence_root / "summary.json"
        summary_json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=True), encoding="utf-8")
        artifacts["intelligence_summary_json_path"] = str(summary_json_path)
        written["summary_json_path"] = str(summary_json_path)
        summary_md_path = intelligence_root / "summary.md"
        lines = [
            "# Inteligencia extraida",
            "",
            str(summary.get("summary_text") or "Sin resumen consolidado."),
        ]
        top_validated = list(summary.get("top_validated") or [])
        top_noise = list(summary.get("top_noise") or [])
        limitations = list(summary.get("limitations") or [])
        if top_validated:
            lines.extend(["", "## Observables priorizados"])
            for item in top_validated[:10]:
                lines.append(
                    f"- [{item.get('bucket', 'unknown')}] `{item.get('kind', 'observable')}` "
                    f"`{item.get('value', '')}` -> `{item.get('verdict', 'unknown')}`"
                )
                if item.get("reasoning_summary"):
                    lines.append(f"  {item.get('reasoning_summary')}")
        if top_noise:
            lines.extend(["", "## Ruido descartado"])
            for item in top_noise[:8]:
                lines.append(
                    f"- [{item.get('bucket', 'unknown')}] `{item.get('kind', 'observable')}` "
                    f"`{item.get('value', '')}` -> `{item.get('verdict', 'unknown')}`"
                )
        if limitations:
            lines.extend(["", "## Limitaciones"])
            for item in limitations[:8]:
                lines.append(f"- {item}")
        summary_md_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        artifacts["intelligence_summary_md_path"] = str(summary_md_path)
        written["summary_md_path"] = str(summary_md_path)
    artifacts["intelligence_review_paths"] = review_paths
    return written


def _normalize_review_primary_location(item: dict[str, Any]) -> dict[str, Any] | None:
    primary_location = item.get("primary_location")
    if isinstance(primary_location, dict) and str(primary_location.get("path") or "").strip():
        line = int(primary_location.get("line") or 1)
        snippet = primary_location.get("snippet")
        normalized = {
            "path": str(primary_location.get("path") or ""),
            "line": line,
            "surface": str(primary_location.get("surface") or ""),
        }
        if isinstance(snippet, dict) and str(snippet.get("text") or "").strip():
            normalized["snippet"] = {
                "text": str(snippet.get("text") or ""),
                "start_line": int(snippet.get("start_line") or line),
                "focus_line": int(snippet.get("focus_line") or line),
            }
        return normalized
    locations = item.get("locations")
    if isinstance(locations, list):
        for location in locations:
            if not isinstance(location, dict) or not str(location.get("path") or "").strip():
                continue
            line = int(location.get("line") or 1)
            normalized = {
                "path": str(location.get("path") or ""),
                "line": line,
                "surface": str(location.get("surface") or ""),
            }
            snippet = location.get("snippet")
            if isinstance(snippet, dict) and str(snippet.get("text") or "").strip():
                normalized["snippet"] = {
                    "text": str(snippet.get("text") or ""),
                    "start_line": int(snippet.get("start_line") or line),
                    "focus_line": int(snippet.get("focus_line") or line),
                }
            return normalized
    return None


def _normalize_review_additional_locations_count(item: dict[str, Any]) -> int:
    if item.get("additional_locations_count") is not None:
        return max(0, int(item.get("additional_locations_count") or 0))
    locations = item.get("locations")
    if isinstance(locations, list):
        return max(0, len([location for location in locations if isinstance(location, dict)]) - 1)
    return 0


def _persist_observable_clean_outputs(
    report: dict[str, Any],
    persisted_dir: Path,
) -> dict[str, str]:
    artifacts = report.setdefault("artifacts", {})
    clean_root = persisted_dir / "script-results" / "observables" / "clean"
    clean_root.mkdir(parents=True, exist_ok=True)
    reviews = report.get("intelligence_reviews", {}) or {}
    clean_paths: dict[str, str] = {}
    for bucket in CLEAN_OBSERVABLE_BUCKETS:
        path = clean_root / f"{bucket}.jsonl"
        review = reviews.get(bucket) if isinstance(reviews, dict) else None
        selected = list((review or {}).get("selected") or []) if isinstance(review, dict) else []
        with path.open("w", encoding="utf-8") as handle:
            for item in selected:
                if not isinstance(item, dict):
                    continue
                payload = {
                    "bucket": bucket,
                    "kind": str(item.get("kind") or ""),
                    "value": str(item.get("value") or item.get("normalized_value") or ""),
                    "normalized_value": str(item.get("normalized_value") or item.get("value") or ""),
                    "verdict": str(item.get("verdict") or "inconclusive"),
                    "reasoning_summary": str(item.get("reasoning_summary") or ""),
                    "operational_relevance": str(item.get("operational_relevance") or "low"),
                    "sensitivity": str(item.get("sensitivity") or "unknown"),
                    "false_positive_risk": str(item.get("false_positive_risk") or "medium"),
                    "recommended_follow_up": str(item.get("recommended_follow_up") or ""),
                    "occurrence_count": int(item.get("occurrence_count") or 0),
                    "tool_detectors": list(item.get("tool_detectors") or []),
                    "additional_locations_count": _normalize_review_additional_locations_count(item),
                    "raw_path": str(item.get("raw_path") or ""),
                }
                primary_location = _normalize_review_primary_location(item)
                if primary_location:
                    payload["primary_location"] = primary_location
                handle.write(json.dumps(payload, ensure_ascii=True) + "\n")
        clean_paths[bucket] = str(path)
    artifacts["observable_clean_paths"] = clean_paths
    return clean_paths


def _persist_observable_prefilter_outputs(
    report: dict[str, Any],
    persisted_dir: Path,
    prefilter_artifacts: dict[str, Any],
) -> dict[str, Any]:
    artifacts = report.setdefault("artifacts", {})
    pre_ai_root = persisted_dir / "script-results" / "observables" / "pre-ai"
    pre_ai_root.mkdir(parents=True, exist_ok=True)
    review_paths: dict[str, str] = {}
    skipped_paths: dict[str, str] = {}

    for bucket in PREFILTER_REVIEW_BUCKETS:
        review_path = pre_ai_root / f"{bucket}.review.jsonl"
        review_items = list(((prefilter_artifacts.get(bucket) or {}).get("review")) or [])
        with review_path.open("w", encoding="utf-8") as handle:
            for item in review_items:
                if isinstance(item, dict):
                    handle.write(json.dumps(item, ensure_ascii=True) + "\n")
        review_paths[bucket] = str(review_path)

    for bucket in PREFILTER_SKIPPED_BUCKETS:
        skipped_path = pre_ai_root / f"{bucket}.skipped.jsonl"
        skipped_items = list(((prefilter_artifacts.get(bucket) or {}).get("skipped")) or [])
        with skipped_path.open("w", encoding="utf-8") as handle:
            for item in skipped_items:
                if isinstance(item, dict):
                    handle.write(json.dumps(item, ensure_ascii=True) + "\n")
        skipped_paths[bucket] = str(skipped_path)

    summary_path = pre_ai_root / "prefilter-summary.json"
    summary_path.write_text(
        json.dumps(
            {
                "prefilter_summary": report.get("prefilter_summary", {}),
                "ai_budget_metrics": report.get("ai_budget_metrics", {}),
            },
            indent=2,
            ensure_ascii=True,
        ),
        encoding="utf-8",
    )
    artifacts["observable_prefilter_dir"] = str(pre_ai_root)
    artifacts["observable_prefilter_review_paths"] = review_paths
    artifacts["observable_prefilter_skipped_paths"] = skipped_paths
    artifacts["observable_prefilter_summary_path"] = str(summary_path)
    return {
        "observable_prefilter_dir": str(pre_ai_root),
        "observable_prefilter_review_paths": review_paths,
        "observable_prefilter_skipped_paths": skipped_paths,
        "observable_prefilter_summary_path": str(summary_path),
    }


def _persist_codex_compact_inputs(
    report: dict[str, Any],
    analysis: dict[str, Any],
    persisted_dir: Path,
) -> tuple[Path, Path]:
    artifacts = report.setdefault("artifacts", {})
    inputs_root = persisted_dir / "ai-results" / "codex" / "inputs"
    inputs_root.mkdir(parents=True, exist_ok=True)
    compact_report_path = inputs_root / "report-compact.json"
    compact_analysis_path = inputs_root / "analysis-compact.json"
    artifacts["codex_compact_report_path"] = str(compact_report_path)
    artifacts["codex_compact_analysis_path"] = str(compact_analysis_path)
    artifacts["codex_outputs_dir"] = str(persisted_dir / "ai-results" / "codex")
    compact_report_path.write_text(
        json.dumps(compact_report_payload(report), indent=2, ensure_ascii=True),
        encoding="utf-8",
    )
    compact_analysis_path.write_text(
        json.dumps(compact_analysis_payload(analysis), indent=2, ensure_ascii=True),
        encoding="utf-8",
    )
    return compact_report_path, compact_analysis_path


def _emit(
    emit_event: EventSink | None,
    kind: str,
    phase: str,
    title: str,
    message: str,
    tool: str | None = None,
    severity: str = "info",
    payload: dict[str, Any] | None = None,
) -> None:
    if emit_event:
        emit_event(kind, phase, title, message, tool, severity, payload)


def _summary_counts(report: dict[str, Any]) -> dict[str, int]:
    summary = report.get("summary", {})
    return {
        "domains": int(summary.get("domains_count", 0) or 0),
        "ips": int(summary.get("ips_count", 0) or 0),
        "urls": int(summary.get("urls_count", 0) or 0),
        "endpoints": int(summary.get("endpoints_count", summary.get("api_endpoints_count", 0)) or 0),
        "candidate_secrets": int(summary.get("candidate_secrets_count", 0) or 0),
        "vulnerabilities": int(summary.get("vulnerabilities_count", 0) or 0),
    }


def _emit_post_analysis_phase_markers(
    report: dict[str, Any],
    *,
    emit_event: EventSink | None,
) -> None:
    materialization = report.get("materialization_coverage", {}) or {}
    if materialization:
        emit_payload = {
            "total_files": int(materialization.get("total_files") or 0),
            "materialized_files": int(materialization.get("materialized_files") or 0),
            "blocked_files": int(materialization.get("blocked_files") or 0),
            "error_files": int(materialization.get("error_files") or 0),
        }
        _emit(
            emit_event,
            "job.phase_changed",
            "materialization",
            "Materialización legible",
            (
                f"Se registraron {emit_payload['materialized_files']} archivos materializados "
                f"de {emit_payload['total_files']} inventariados."
            ),
            severity="info",
            payload=emit_payload,
        )
    observables = report.get("observable_summary", {}) or {}
    if observables:
        emit_payload = {
            "total_observables": int(observables.get("total_observables") or 0),
            "domains": int(observables.get("domains_count") or 0),
            "urls": int(observables.get("urls_count") or 0),
            "endpoints": int(observables.get("endpoints_count", observables.get("api_endpoints_count", 0)) or 0),
            "ips": int(observables.get("ips_count") or 0),
            "secrets": int(observables.get("secrets_count") or 0),
        }
        _emit(
            emit_event,
            "job.phase_changed",
            "observable_extraction",
            "Extracción de observables",
            (
                f"Se consolidaron {emit_payload['total_observables']} observables "
                f"entre dominios, URLs, endpoints, IPs y secretos."
            ),
            severity="info",
            payload=emit_payload,
        )
    readable_dir = str(((report.get("artifacts") or {}).get("readable_dir")) or "").strip()
    if readable_dir:
        _emit(
            emit_event,
            "job.phase_changed",
            "readable_persisted",
            "Contenido legible persistido",
            f"El material legible quedó disponible en {readable_dir}.",
            severity="info",
            payload={"readable_dir": readable_dir},
        )


def analyze_job(
    spec: JobRuntimeSpec,
    *,
    emit_event: EventSink | None = None,
    runtime_config: dict[str, Any],
) -> AnalysisOutcome:
    artifact_type, lane_name = infer_job_artifact_type(
        spec.artifact_path,
        spec.artifact_type_hint,
        spec.analysis_context,
    )
    _emit(
        emit_event,
        "job.started",
        "queued",
        "Job iniciado",
        f"Se procesara {spec.artifact_path.name} para el proyecto {spec.project_name}.",
    )
    _emit(
        emit_event,
        "job.phase_changed",
        "classification",
        "Artefacto clasificado",
        f"Tipo inferido: {artifact_type}; lane: {lane_name}.",
        severity="info",
        payload={"artifact_type": artifact_type, "lane_name": lane_name},
    )
    for tool_name in _planned_tools_for_job(artifact_type, enable_external_tools=spec.enable_external_tools):
        _emit(
            emit_event,
            "tool.planned",
            artifact_type,
            f"Herramienta planificada: {tool_name}",
            f"{tool_name} esta en el lane {artifact_type}.",
            tool_name,
            "debug",
            None,
        )

    _emit(
        emit_event,
        "job.phase_changed",
        "analysis",
        "Analisis determinista",
        "Se ejecuta el lane principal del escaner.",
        severity="info",
    )
    report = run_legacy_analysis(
        artifact_path=spec.artifact_path,
        artifact_type=artifact_type,
        project_name=spec.project_name,
        enable_external_tools=spec.enable_external_tools,
        emit_event=emit_event,
        runtime_config=runtime_config,
    )
    _emit_post_analysis_phase_markers(report, emit_event=emit_event)
    if artifact_type == "firmware":
        family = report.get("family", {}) or {}
        if family.get("family_detected"):
            _emit(
                emit_event,
                "job.family_detected",
                "classification",
                "Familia de firmware detectada",
                (
                    f"{family.get('family_detected')} con confianza "
                    f"{family.get('family_confidence', 'low')}"
                ),
                severity="info",
                payload={
                    "family_detected": family.get("family_detected"),
                    "family_confidence": family.get("family_confidence"),
                    "pivot_reason": family.get("pivot_reason"),
                },
            )
        for step in report.get("methodology_steps", []):
            _emit(
                emit_event,
                "job.methodology_step",
                str(step.get("phase") or "analysis"),
                str(step.get("title") or "Paso metodologico"),
                str(step.get("reason") or ""),
                severity="info" if str(step.get("status") or "") == "success" else "warning",
                payload={"status": step.get("status"), "artifacts": step.get("artifacts", [])},
            )
        for validation in report.get("active_validations", []):
            _emit(
                emit_event,
                "job.active_validation",
                "analysis",
                f"Validacion {validation.get('protocol', 'active')}",
                (
                    f"{validation.get('target', 'unknown')} -> "
                    f"{validation.get('status', 'unknown')}"
                ),
                severity="info",
                payload={
                    "protocol": validation.get("protocol"),
                    "target": validation.get("target"),
                    "status": validation.get("status"),
                    "artifact": validation.get("artifact"),
                },
            )
    persisted_dir = Path(str(report.get("artifacts", {}).get("persisted_dir") or "")) if report.get("artifacts", {}).get("persisted_dir") else None
    report_path = Path(str(report.get("artifacts", {}).get("persisted_report_path") or "")) if report.get("artifacts", {}).get("persisted_report_path") else None
    analysis_path = Path(str(report.get("artifacts", {}).get("analysis_json_path") or "")) if report.get("artifacts", {}).get("analysis_json_path") else None
    analysis_path = _rewrite_report_with_analysis_context(
        report,
        analysis_context=spec.analysis_context,
        persisted_dir=persisted_dir,
        report_path=report_path,
    ) or analysis_path
    if persisted_dir:
        from scanner_mcp.analysis import build_agent_summary_context_payload, build_analysis

        current_analysis = build_analysis(report, run_dir=persisted_dir)
        intelligence_config = {
            **runtime_config,
            "intelligence": {
                **dict((runtime_config.get("intelligence") or {})),
                "enabled": bool(spec.enable_intelligence),
            },
        }
        intelligence_result = run_intelligence_pipeline(
            artifact_type=artifact_type,
            artifact_path=spec.artifact_path,
            report=report,
            analysis=current_analysis,
            analysis_context=spec.analysis_context,
            emit_event=emit_event,
            config=intelligence_config,
        )
        report["intelligence_reviews"] = intelligence_result.get("reviews", {})
        report["intelligence_summary"] = intelligence_result.get("summary", {})
        report["observable_cleaning_summary"] = intelligence_result.get("observable_cleaning_summary", {})
        report["prefilter_summary"] = intelligence_result.get("prefilter_summary", {})
        report["ai_budget_metrics"] = intelligence_result.get("ai_budget_metrics", {})
        _persist_observable_prefilter_outputs(
            report,
            persisted_dir,
            intelligence_result.get("prefilter_artifacts", {}) or {},
        )
        _persist_observable_clean_outputs(report, persisted_dir)
        _persist_intelligence_artifacts(report, persisted_dir)
        if report_path:
            report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
        analysis_path = _persist_analysis_snapshot(report, persisted_dir)

    _emit(
        emit_event,
        "finding.emitted",
        "analysis",
        "Resumen de hallazgos",
        json.dumps(_summary_counts(report), ensure_ascii=True),
        severity="info",
        payload=_summary_counts(report),
    )
    if persisted_dir:
        _emit(
            emit_event,
            "artifact.persisted",
            "persisted",
            "Artefactos persistidos",
            f"Resultados guardados en {persisted_dir}",
            severity="info",
            payload={"persisted_dir": str(persisted_dir)},
        )

    codex_result: dict[str, Any] = {}
    codex_summary = ""
    if spec.enable_intelligence:
        _emit(
            emit_event,
            "job.phase_changed",
            "codex_synthesis",
            "Sintesis con Codex",
            "Codex resumira el analisis y priorizara los hallazgos.",
            severity="info",
        )
        codex_report_path = report_path or spec.artifact_path
        codex_analysis_path = analysis_path
        if persisted_dir:
            current_analysis_for_codex = report.get("analysis")
            if not isinstance(current_analysis_for_codex, dict):
                from scanner_mcp.analysis import build_analysis

                current_analysis_for_codex = build_analysis(report, run_dir=persisted_dir)
            codex_report_path, codex_analysis_path = _persist_codex_compact_inputs(
                report,
                current_analysis_for_codex,
                persisted_dir,
            )
        codex_result = run_codex_summary(
            artifact_type=artifact_type if artifact_type in {"apk", "firmware", "elf"} else "binary",
            artifact_path=spec.artifact_path,
            report_path=codex_report_path,
            analysis_path=codex_analysis_path,
            analysis_context=spec.analysis_context,
            emit_event=emit_event,
            config=runtime_config,
        )
        codex_summary = codex_result.get("final_text") or ""
        if persisted_dir and codex_summary:
            codex_root = persisted_dir / "ai-results" / "codex"
            codex_root.mkdir(parents=True, exist_ok=True)
            codex_summary_path = codex_root / "codex-summary.md"
            codex_summary_path.write_text(codex_summary + "\n", encoding="utf-8")
            report.setdefault("artifacts", {})["codex_summary_path"] = str(codex_summary_path)
        if persisted_dir:
            from scanner_mcp.analysis import build_agent_summary_context_payload, build_analysis

            current_analysis = build_analysis(report, run_dir=persisted_dir)
            summary_payload = build_agent_summary_context_payload(report, current_analysis)
            agent_summary_result = run_codex_agent_summary(
                artifact_type=artifact_type if artifact_type in {"apk", "firmware", "elf"} else "binary",
                artifact_path=spec.artifact_path,
                summary_payload=summary_payload,
                analysis_context=spec.analysis_context,
                emit_event=emit_event,
                config=runtime_config,
            )
            narrative = str(agent_summary_result.get("final_text") or "").strip()
            if narrative:
                codex_root = persisted_dir / "ai-results" / "codex"
                codex_root.mkdir(parents=True, exist_ok=True)
                report["agent_summary_card"] = {
                    "title": str((current_analysis.get("identity") or {}).get("label") or spec.artifact_path.name),
                    "status": str((report.get("scan") or {}).get("status") or "unknown"),
                    "generated_at": _codex_generated_at(),
                    "narrative": narrative,
                    "source": "codex",
                }
                agent_summary_path = codex_root / "agent-summary-card.md"
                agent_summary_path.write_text(narrative + "\n", encoding="utf-8")
                report.setdefault("artifacts", {})["agent_summary_card_path"] = str(agent_summary_path)
            analysis_path = _persist_analysis_snapshot(report, persisted_dir)
    else:
        report["codex_summary"] = None
        report.pop("agent_summary_card", None)
    if report_path:
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")

    _emit(
        emit_event,
        "job.completed",
        "completed",
        "Job completado",
        f"Estado final del lane: {report.get('scan', {}).get('status', 'unknown')}",
        severity="info",
        payload={"report_path": str(report_path) if report_path else None},
    )
    return AnalysisOutcome(
        artifact_type=artifact_type,
        lane_name=lane_name,
        report=report,
        persisted_dir=persisted_dir,
        report_path=report_path,
        analysis_path=analysis_path,
        codex_session_id=str(codex_result.get("thread_id") or "") or None,
        codex_summary=codex_summary or None,
        codex_events=list(codex_result.get("raw_events", [])),
    )


def _codex_generated_at() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
