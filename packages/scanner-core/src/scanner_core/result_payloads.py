from __future__ import annotations

from copy import deepcopy
import re
from typing import Any

HEAVY_RESULT_KEYS = {"analysis", "file_inventory", "readable_material_registry", "observable_inventory"}
HEAVY_ANALYSIS_KEYS = {"readable_material_registry", "observable_inventory"}
HEAVY_FINDING_BUCKETS: set[str] = set()
DEFAULT_PREVIEW_LIMIT = 200


def _preview_list(value: Any, *, limit: int = DEFAULT_PREVIEW_LIMIT) -> Any:
    if not isinstance(value, list):
        return value
    return deepcopy(value[:limit])


def _compact_findings(findings: Any, *, limit: int = DEFAULT_PREVIEW_LIMIT) -> Any:
    if not isinstance(findings, dict):
        return findings
    compact: dict[str, Any] = {}
    for key, value in findings.items():
        if key in HEAVY_FINDING_BUCKETS and isinstance(value, list):
            compact[f"{key}_preview"] = _preview_list(value, limit=limit)
            compact[f"{key}_count"] = len(value)
            continue
        compact[key] = deepcopy(value)
    return compact


def _compact_observable_summary(payload: dict[str, Any]) -> dict[str, Any]:
    summary = deepcopy(payload.get("observable_summary", {}) or {})
    if not isinstance(summary, dict):
        return {}
    return summary


def _humanize_limitation(value: Any) -> str:
    text = str(value or "").strip()
    if re.match(r"(?is)^jadx:\s*INFO\s+-\s+(?:loading|processing|progress:)", text):
        return (
            "jadx: la decompilación no terminó limpiamente; se conservaron artefactos parciales y "
            "el log crudo queda disponible en raw_results."
        )
    if len(text) > 500:
        return text[:500].rstrip() + " ...<truncated>"
    return text


def _compact_limitations(value: Any) -> Any:
    if not isinstance(value, list):
        return value
    return [_humanize_limitation(item) for item in value]


def _compact_agent_summary_card(value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    compact = deepcopy(value)
    if "limitations" in compact:
        compact["limitations"] = _compact_limitations(compact.get("limitations"))
    return compact


def _compact_intelligence_reviews(value: Any, *, limit: int = DEFAULT_PREVIEW_LIMIT) -> Any:
    if not isinstance(value, dict):
        return value
    compact: dict[str, Any] = {}
    for bucket, review in value.items():
        if not isinstance(review, dict):
            compact[str(bucket)] = review
            continue
        compact_review = deepcopy(review)
        selected = compact_review.get("selected")
        if isinstance(selected, list):
            compact_review["selected"] = _preview_list(selected, limit=limit)
            compact_review["selected_preview_count"] = len(selected)
        discarded = compact_review.get("discarded")
        if isinstance(discarded, list):
            compact_review["discarded_count"] = len(discarded)
            compact_review.pop("discarded", None)
        compact[str(bucket)] = compact_review
    return compact


def compact_report_payload(report: dict[str, Any], *, preview_limit: int = DEFAULT_PREVIEW_LIMIT) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    omitted: dict[str, Any] = {}
    for key, value in report.items():
        if key in HEAVY_RESULT_KEYS:
            if isinstance(value, list):
                omitted[key] = {"type": "list", "count": len(value)}
            elif isinstance(value, dict):
                omitted[key] = {"type": "dict", "keys": sorted(str(item) for item in value.keys())[:50]}
            else:
                omitted[key] = {"type": type(value).__name__}
            continue
        if key == "findings":
            compact[key] = _compact_findings(value, limit=preview_limit)
            continue
        if key == "raw_results" and isinstance(value, dict):
            compact["raw_results_summary"] = {"keys": sorted(str(item) for item in value.keys())}
            omitted[key] = {"type": "dict", "keys": sorted(str(item) for item in value.keys())[:50]}
            continue
        if key == "limitations":
            compact[key] = _compact_limitations(value)
            continue
        if key == "agent_summary_card":
            compact[key] = _compact_agent_summary_card(value)
            continue
        if key == "intelligence_reviews":
            compact[key] = _compact_intelligence_reviews(value, limit=preview_limit)
            continue
        if key == "high_value_secret_files" and isinstance(value, list):
            compact[key] = _preview_list(value, limit=preview_limit)
            compact["high_value_secret_files_count"] = len(value)
            continue
        compact[key] = deepcopy(value)

    compact["compact_view"] = {
        "enabled": True,
        "omitted": omitted,
        "observable_summary": _compact_observable_summary(report),
    }
    return compact


def compact_analysis_payload(analysis: dict[str, Any], *, preview_limit: int = DEFAULT_PREVIEW_LIMIT) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    omitted: dict[str, Any] = {}
    for key, value in analysis.items():
        if key in HEAVY_ANALYSIS_KEYS:
            if isinstance(value, list):
                omitted[key] = {"type": "list", "count": len(value)}
            elif isinstance(value, dict):
                omitted[key] = {"type": "dict", "keys": sorted(str(item) for item in value.keys())[:50]}
            else:
                omitted[key] = {"type": type(value).__name__}
            continue
        if key == "high_value_secret_files" and isinstance(value, list):
            compact[key] = _preview_list(value, limit=preview_limit)
            compact["high_value_secret_files_count"] = len(value)
            continue
        if key == "limitations":
            compact[key] = _compact_limitations(value)
            continue
        if key == "agent_summary_card":
            compact[key] = _compact_agent_summary_card(value)
            continue
        if key == "intelligence_reviews":
            compact[key] = _compact_intelligence_reviews(value, limit=preview_limit)
            continue
        compact[key] = deepcopy(value)
    compact["compact_view"] = {
        "enabled": True,
        "omitted": omitted,
        "observable_summary": deepcopy(analysis.get("observable_summary", {}) or {}),
    }
    return compact
