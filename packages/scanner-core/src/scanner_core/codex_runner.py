from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from scanner_core.settings import load_platform_config
from scanner_core.tool_resolver import build_runtime_env
from scanner_core.types import EventSink


def _specialist_for_lane(lane: str, config: dict[str, Any]) -> str:
    return str(config.get("codex", {}).get("specialist_agents", {}).get(lane) or "scanner_maintainer")


def _intelligence_specialist_for_category(category: str, config: dict[str, Any]) -> str:
    return str(config.get("codex", {}).get("intelligence_agents", {}).get(category) or "scanner_maintainer")


def build_codex_summary_prompt(
    *,
    artifact_type: str,
    artifact_path: Path,
    report_path: Path,
    analysis_path: Path | None,
    analysis_context: str | None,
    config: dict[str, Any],
) -> str:
    specialist = _specialist_for_lane(artifact_type, config)
    analysis_hint = f"- Analysis JSON: {analysis_path}" if analysis_path else "- Analysis JSON: no disponible"
    context = str(analysis_context or "").strip()
    return "\n".join(
        [
            f"Spawn {specialist}.",
            "Analiza el resultado del escaneo y responde en espanol con una sintesis breve y accionable.",
            f"- Artifact path: {artifact_path}",
            f"- Report JSON: {report_path}",
            analysis_hint,
            (
                f"- Contexto declarado por el usuario: {context}"
                if context
                else "- Contexto declarado por el usuario: no disponible"
            ),
            "Trata el contexto del usuario como pista operativa blanda: puede ayudar a entender el dispositivo o proposito, pero no reemplaza la evidencia tecnica del archivo.",
            "Tu respuesta debe cubrir:",
            "1. Que parece ser el artefacto",
            "2. Hallazgos mas importantes",
            "3. Secretos encontrados, si existen",
            "4. Limitaciones del analisis",
            "No expongas cadena de pensamiento. Usa como maximo 8 bullets cortos.",
        ]
    )


def build_codex_agent_summary_prompt(
    *,
    artifact_type: str,
    artifact_path: Path,
    summary_payload: dict[str, Any],
    analysis_context: str | None,
    config: dict[str, Any],
) -> str:
    specialist = _specialist_for_lane(artifact_type, config)
    context = str(analysis_context or "").strip()
    payload_json = json.dumps(summary_payload, ensure_ascii=True, separators=(",", ":"))
    return "\n".join(
        [
            f"Spawn {specialist}.",
            "Redacta en espanol la card principal 'Resumen completo del analisis'.",
            f"- Artifact path: {artifact_path}",
            (
                f"- Contexto declarado por el usuario: {context}"
                if context
                else "- Contexto declarado por el usuario: no disponible"
            ),
            "Usa solo el payload estructurado de abajo como fuente de verdad. No inventes hallazgos, no cites rutas temporales y no reemplaces evidencia tecnica con suposiciones.",
            "Si el payload indica que solo hubo inventario de APKs embebidas, dilo explicitamente y no menciones hallazgos profundos de APK que no existan en la corrida.",
            "La salida debe ser narrativa libre, clara y accionable, en 3 a 6 parrafos cortos, sin bullets.",
            "Incluye: que es el artefacto, que metodologia se ejecuto, que se extrajo o reconstruyo, que material sensible o configuracion relevante se encontro, que se valido activamente y que quedo fuera o inconcluso.",
            "Payload estructurado:",
            payload_json,
        ]
    )


def build_codex_intelligence_review_prompt(
    *,
    category: str,
    artifact_type: str,
    artifact_path: Path,
    payload: dict[str, Any],
    analysis_context: str | None,
    config: dict[str, Any],
) -> str:
    specialist = _intelligence_specialist_for_category(category, config)
    context = str(analysis_context or "").strip()
    payload_json = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    if category == "endpoints":
        return "\n".join(
            [
                f"Spawn {specialist}.",
                f"Reconstruye peticiones probables para observables del bucket `{category}` en un artefacto `{artifact_type}`.",
                f"- Artifact path: {artifact_path}",
                (
                    f"- Contexto declarado por el usuario: {context}"
                    if context
                    else "- Contexto declarado por el usuario: no disponible"
                ),
                "Trabaja solo offline y solo con el payload estructurado. No recorras el filesystem ni inventes tráfico real.",
                "Cada observable ya trae contexto compacto del archivo fuente: metodos, cabeceras, hosts cercanos, topics MQTT, hints de broker y snippets locales.",
                "Si falta informacion, usa placeholders explicitos como $HOSTNAME, $METHOD, $TOPIC, $BROKER_HOST o $BROKER_PORT.",
                "No fabriques una request completa si solo hay strings genéricos de librería sin endpoint correlacionado.",
                "Debes responder SOLO JSON valido con este esquema:",
                '{'
                '"bucket":"endpoints",'
                '"raw_path":"...",'
                '"reviewed_count":0,'
                '"selected_count":0,'
                '"discarded_count":0,'
                '"summary":"...",'
                '"selected":['
                '{"kind":"endpoint","value":"...","normalized_value":"...","verdict":"validated_semantically|likely_real|context_dependent|public_or_non_secret|likely_noise|inconclusive","reasoning_summary":"...","operational_relevance":"high|medium|low","sensitivity":"high|medium|low|public|internal|unknown","false_positive_risk":"low|medium|high","recommended_follow_up":"...","occurrence_count":0,"tool_detectors":["..."],"primary_location":{"relative_path":"...","line":1,"surface":"...","snippet":{"text":"...","start_line":1,"focus_line":1}},"additional_locations_count":0,"context_status":"analyzed|heavy_source_skipped|not_classified","context_warning":"...","request_variants":[{"protocol":"http|websocket|mqtt","confidence":"high|medium|low","completeness":"complete|partial|heavy_source_skipped","request_text":"...","structured":{"method":"...","scheme":"...","host":"...","port":"...","path":"...","headers":{"Header":"value"},"body":"..."},"evidence_refs":["..."]}]}'
                '],'
                '"discarded":['
                '{"kind":"endpoint","value":"...","normalized_value":"...","verdict":"likely_noise|public_or_non_secret|inconclusive","reasoning_summary":"...","occurrence_count":0,"tool_detectors":["..."],"primary_location":{"relative_path":"...","line":1,"surface":"...","snippet":{"text":"...","start_line":1,"focus_line":1}},"additional_locations_count":0,"context_status":"analyzed|heavy_source_skipped|not_classified","context_warning":"...","request_variants":[]}'
                '],'
                '"limitations":["..."]'
                '}',
                "Para HTTP incluye metodo, path, host, headers y body cuando existan.",
                "Para WebSocket usa GET + Upgrade: websocket y las cabeceras relevantes cuando existan.",
                "Para MQTT arma variantes de publish/subscribe/unsubscribe con broker/topic/payload o placeholders si faltan datos.",
                "Usa el payload estructurado como fuente de verdad.",
                payload_json,
            ]
        )
    return "\n".join(
        [
            f"Spawn {specialist}.",
            f"Revisa observables del bucket `{category}` para un artefacto `{artifact_type}`.",
            f"- Artifact path: {artifact_path}",
            (
                f"- Contexto declarado por el usuario: {context}"
                if context
                else "- Contexto declarado por el usuario: no disponible"
            ),
            "Valida solo semánticamente y offline. No asumas pruebas activas, no inventes datos, no uses run.log ni recorras el árbol completo.",
            "El payload ya viene deduplicado por valor normalizado y conserva una ubicación principal relativa, conteo adicional de ubicaciones, detectores y un snippet acotado como fuente de verdad.",
            "Los candidatos ya pasaron por un prefiltrado determinista: solo estás viendo el subconjunto ambiguo que realmente necesita juicio semántico.",
            "Debes responder SOLO JSON valido con este esquema:",
            '{'
            '"bucket": "...", '
            '"raw_path": "...", '
            '"reviewed_count": 0, '
            '"selected_count": 0, '
            '"discarded_count": 0, '
            '"summary": "...", '
            '"selected": ['
            '{"kind":"...","value":"...","normalized_value":"...","verdict":"validated_semantically|likely_real|context_dependent|public_or_non_secret|likely_noise|inconclusive","reasoning_summary":"...","operational_relevance":"high|medium|low","sensitivity":"high|medium|low|public|internal|unknown","false_positive_risk":"low|medium|high","recommended_follow_up":"...","occurrence_count":0,"tool_detectors":["..."],"primary_location":{"relative_path":"...","line":1,"surface":"...","snippet":{"text":"...","start_line":1,"focus_line":1}},"additional_locations_count":0}'
            '], '
            '"discarded": ['
            '{"kind":"...","value":"...","normalized_value":"...","verdict":"likely_noise|public_or_non_secret|inconclusive","reasoning_summary":"...","occurrence_count":0,"tool_detectors":["..."],"primary_location":{"relative_path":"...","line":1,"surface":"...","snippet":{"text":"...","start_line":1,"focus_line":1}},"additional_locations_count":0}'
            '], '
            '"limitations": ["..."]'
            '}',
            "Usa el payload estructurado como fuente de verdad.",
            payload_json,
        ]
    )


def build_codex_intelligence_summary_prompt(
    *,
    artifact_type: str,
    artifact_path: Path,
    payload: dict[str, Any],
    analysis_context: str | None,
    config: dict[str, Any],
) -> str:
    specialist = _intelligence_specialist_for_category("summary", config)
    context = str(analysis_context or "").strip()
    payload_json = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    return "\n".join(
        [
            f"Spawn {specialist}.",
            f"Consolida la inteligencia extraida para un artefacto `{artifact_type}`.",
            f"- Artifact path: {artifact_path}",
            (
                f"- Contexto declarado por el usuario: {context}"
                if context
                else "- Contexto declarado por el usuario: no disponible"
            ),
            "Responde SOLO JSON valido con este esquema:",
            '{'
            '"summary_text":"...",'
            '"bucket_reviews":[{"bucket":"...","reviewed_count":0,"selected_count":0,"discarded_count":0,"summary":"..."}],'
            '"top_validated":[{"bucket":"...","kind":"...","value":"...","verdict":"...","reasoning_summary":"..."}],'
            '"top_noise":[{"bucket":"...","kind":"...","value":"...","verdict":"...","reasoning_summary":"..."}],'
            '"limitations":["..."]'
            '}',
            "No inventes observables ni validaciones activas. Usa solo el payload.",
            payload_json,
        ]
    )


def _run_codex_prompt(
    *,
    prompt: str,
    phase: str,
    started_title: str,
    started_message: str,
    decision_title: str,
    emit_event: EventSink | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    codex_cfg = runtime["codex"]
    command = [
        str(codex_cfg["command"]),
        "exec",
        "--skip-git-repo-check",
        "--sandbox",
        str(codex_cfg["sandbox"]),
        "-C",
        str(codex_cfg["repo_root"]),
        "--json",
        prompt,
    ]
    model = str(codex_cfg.get("model") or "").strip()
    if model:
        command.extend(["-m", model])

    if emit_event:
        emit_event(
            "codex.started",
            phase,
            started_title,
            started_message,
            "codex",
            "info",
            {"command": command},
        )

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=build_runtime_env(runtime),
    )

    final_messages: list[str] = []
    raw_events: list[dict[str, Any]] = []
    thread_id: str | None = None
    assert process.stdout is not None
    for line in process.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            if emit_event:
                emit_event(
                    "codex.log",
                    phase,
                    "Codex log",
                    line,
                    "codex",
                    "debug",
                    None,
                )
            continue
        raw_events.append(parsed)
        event_type = str(parsed.get("type") or "")
        if event_type == "thread.started":
            thread_id = str(parsed.get("thread_id") or "")
        elif event_type == "item.completed":
            item = parsed.get("item", {})
            if item.get("type") == "agent_message":
                text = str(item.get("text") or "").strip()
                if text:
                    final_messages.append(text)
                    if emit_event:
                        emit_event(
                            "codex.decision",
                            phase,
                            decision_title,
                            text,
                            "codex",
                            "info",
                            {"thread_id": thread_id},
                        )
        elif emit_event:
            emit_event(
                "codex.event",
                phase,
                f"Evento {event_type}",
                json.dumps(parsed, ensure_ascii=True),
                "codex",
                "debug",
                parsed,
            )

    return_code = process.wait()
    final_text = "\n".join(message for message in final_messages if message).strip()
    if emit_event:
        emit_event(
            "codex.finished",
            phase,
            "Codex finalizado",
            f"exit_code={return_code}",
            "codex",
            "info" if return_code == 0 else "warning",
            {"thread_id": thread_id, "exit_code": return_code},
        )

    return {
        "ok": return_code == 0,
        "thread_id": thread_id,
        "final_text": final_text,
        "raw_events": raw_events,
        "exit_code": return_code,
    }


def run_codex_summary(
    *,
    artifact_type: str,
    artifact_path: Path,
    report_path: Path,
    analysis_path: Path | None,
    analysis_context: str | None = None,
    emit_event: EventSink | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    prompt = build_codex_summary_prompt(
        artifact_type=artifact_type,
        artifact_path=artifact_path,
        report_path=report_path,
        analysis_path=analysis_path,
        analysis_context=analysis_context,
        config=runtime,
    )
    return _run_codex_prompt(
        prompt=prompt,
        phase="codex_synthesis",
        started_title="Codex inicia sintesis",
        started_message="Se lanza codex exec --json para resumir el analisis.",
        decision_title="Decision de Codex",
        emit_event=emit_event,
        config=runtime,
    )


def run_codex_agent_summary(
    *,
    artifact_type: str,
    artifact_path: Path,
    summary_payload: dict[str, Any],
    analysis_context: str | None = None,
    emit_event: EventSink | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    prompt = build_codex_agent_summary_prompt(
        artifact_type=artifact_type,
        artifact_path=artifact_path,
        summary_payload=summary_payload,
        analysis_context=analysis_context,
        config=runtime,
    )
    return _run_codex_prompt(
        prompt=prompt,
        phase="codex_summary_card",
        started_title="Codex inicia resumen completo",
        started_message="Se lanza codex exec --json para redactar la card principal del analisis.",
        decision_title="Resumen completo de Codex",
        emit_event=emit_event,
        config=runtime,
    )


def run_codex_intelligence_review(
    *,
    category: str,
    artifact_type: str,
    artifact_path: Path,
    payload: dict[str, Any],
    analysis_context: str | None = None,
    emit_event: EventSink | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    prompt = build_codex_intelligence_review_prompt(
        category=category,
        artifact_type=artifact_type,
        artifact_path=artifact_path,
        payload=payload,
        analysis_context=analysis_context,
        config=runtime,
    )
    return _run_codex_prompt(
        prompt=prompt,
        phase=f"intelligence_review_{category}",
        started_title=f"Codex inicia review {category}",
        started_message=f"Se lanza codex exec --json para revisar observables de {category}.",
        decision_title=f"Review de inteligencia {category}",
        emit_event=emit_event,
        config=runtime,
    )


def run_codex_intelligence_summary(
    *,
    artifact_type: str,
    artifact_path: Path,
    payload: dict[str, Any],
    analysis_context: str | None = None,
    emit_event: EventSink | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runtime = config or load_platform_config()["config"]
    prompt = build_codex_intelligence_summary_prompt(
        artifact_type=artifact_type,
        artifact_path=artifact_path,
        payload=payload,
        analysis_context=analysis_context,
        config=runtime,
    )
    return _run_codex_prompt(
        prompt=prompt,
        phase="intelligence_summary",
        started_title="Codex inicia consolidacion de inteligencia",
        started_message="Se lanza codex exec --json para consolidar la inteligencia extraida.",
        decision_title="Resumen de inteligencia",
        emit_event=emit_event,
        config=runtime,
    )
