from __future__ import annotations

import contextlib
import json
import re
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Iterator

from scanner_core.classifier import classify_artifact_content, classify_artifact_context
from scanner_core.paths import MCP_SRC_ROOT
from scanner_core.settings import load_platform_config
from scanner_core.tool_resolver import scoped_runtime_env
from scanner_core.types import EventSink

if str(MCP_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_SRC_ROOT))

from scanner_mcp.config import load_scanner_config, normalize_artifact_type, suffix_candidates  # noqa: E402
from scanner_mcp import server as legacy_server  # noqa: E402


LANE_TOOLS: dict[str, list[str]] = {
    "apk": ["apktool", "jadx", "apkleaks", "mobsf", "trufflehog", "gitleaks"],
    "firmware": [
        "unblob",
        "binwalk",
        "payload-dumper-go",
        "simg2img",
        "fsck.erofs",
        "debugfs",
        "unpack_bootimg.py",
        "lz4",
        "cpio",
        "unzip",
        "aapt",
        "apkanalyzer",
        "syft",
        "grype",
        "avbtool",
        "openssl",
        "strings",
        "readelf",
        "objdump",
        "rabin2",
    ],
    "elf": ["file", "strings", "readelf", "objdump", "rabin2"],
    "binary": ["capa", "floss"],
    "msix": ["unzip", "file", "rabin2", "capa", "floss", "openssl"],
    "appx": ["unzip", "file", "rabin2", "capa", "floss", "openssl"],
    "msixbundle": ["unzip", "file", "rabin2", "capa", "floss", "openssl"],
    "appxbundle": ["unzip", "file", "rabin2", "capa", "floss", "openssl"],
}

WINDOWS_PACKAGE_TYPES = {"msix", "appx", "msixbundle", "appxbundle"}

SENSITIVE_OR_BULK_STDOUT_TOOLS = {
    "gitleaks",
    "objdump",
    "rabin2",
    "readelf",
    "strings",
    "trufflehog",
}
MAX_STREAMED_LINE_CHARS = 900
DEFAULT_TOOL_LOG_CONFIG: dict[str, Any] = {
    "enabled": True,
    "safe_stdout_lines": 240,
    "noisy_stdout_lines": 60,
    "max_line_chars": 900,
    "redact_sensitive": True,
}


def _positive_int(value: Any, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _resolve_tool_log_config(raw_config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = {**DEFAULT_TOOL_LOG_CONFIG, **(raw_config or {})}
    return {
        "enabled": bool(config.get("enabled", True)),
        "safe_stdout_lines": _positive_int(config.get("safe_stdout_lines"), DEFAULT_TOOL_LOG_CONFIG["safe_stdout_lines"]),
        "noisy_stdout_lines": _positive_int(config.get("noisy_stdout_lines"), DEFAULT_TOOL_LOG_CONFIG["noisy_stdout_lines"]),
        "max_line_chars": _positive_int(config.get("max_line_chars"), DEFAULT_TOOL_LOG_CONFIG["max_line_chars"]),
        "redact_sensitive": bool(config.get("redact_sensitive", True)),
    }


def infer_artifact_type(
    path: Path,
    artifact_type_hint: str | None = None,
    analysis_context: str | None = None,
) -> tuple[str, str]:
    if artifact_type_hint:
        normalized_hint = normalize_artifact_type(artifact_type_hint)
        if normalized_hint in {"apk", "firmware", "elf", "binary"}:
            return normalized_hint, _lane_name_for_artifact_type(normalized_hint)
        if normalized_hint in {"exe", "dll", "msi", *WINDOWS_PACKAGE_TYPES}:
            return normalized_hint, "binary_smoke_test"

    content_type = classify_artifact_content(path)
    if content_type == "apk":
        return "apk", "apk_static_analysis"
    if content_type == "firmware":
        return "firmware", "firmware_static_analysis"
    if content_type == "elf":
        return "elf", "elf_static_analysis"
    if content_type == "binary":
        inferred = legacy_server._infer_binary_artifact_type(path)
        return inferred, "binary_smoke_test"
    if content_type in WINDOWS_PACKAGE_TYPES:
        return content_type, "binary_smoke_test"

    soft_context = " ".join(part for part in [analysis_context, artifact_type_hint] if str(part or "").strip())
    context_type = classify_artifact_context(soft_context)
    if context_type == "apk":
        return "apk", "apk_static_analysis"
    if context_type == "firmware":
        return "firmware", "firmware_static_analysis"
    if context_type == "elf":
        return "elf", "elf_static_analysis"
    if context_type == "binary":
        return "binary", "binary_smoke_test"

    config = load_scanner_config()["config"]
    candidates = suffix_candidates(path)
    lane_map = (
        ("apk_static_analysis", "apk"),
        ("firmware_static_analysis", "firmware"),
        ("elf_static_analysis", "elf"),
        ("binary_smoke_test", "binary"),
    )
    for lane_name, artifact_type in lane_map:
        supported = set(config.get("supported_extensions", {}).get(lane_name, []))
        if any(candidate in supported for candidate in candidates):
            if artifact_type == "binary":
                inferred = legacy_server._infer_binary_artifact_type(path)
                return inferred, lane_name
            return artifact_type, lane_name
    return "binary", "binary_smoke_test"


def _lane_name_for_artifact_type(artifact_type: str) -> str:
    if artifact_type == "apk":
        return "apk_static_analysis"
    if artifact_type == "firmware":
        return "firmware_static_analysis"
    if artifact_type == "elf":
        return "elf_static_analysis"
    return "binary_smoke_test"


def _redact_sensitive_for_event(line: str) -> str:
    redacted = line
    redacted = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", "Bearer <redacted>", redacted)
    redacted = re.sub(
        r"(?i)\b(Authorization\s*:\s*)(?:Bearer\s+)?[A-Za-z0-9._~+/=-]{12,}",
        r"\1<redacted>",
        redacted,
    )
    redacted = re.sub(r"\bAIza[0-9A-Za-z_-]{20,}\b", "<redacted-google-api-key>", redacted)
    redacted = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<redacted-aws-access-key>", redacted)
    redacted = re.sub(
        r"(?i)(\b(?:api[_-]?key|access[_-]?token|token|secret|password|passwd|passphrase|private[_-]?key)\b\s*[=:]\s*)([^\s,;\"']{8,})",
        r"\1<redacted>",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(\"(?:raw|api[_-]?key|token|secret|password|passphrase|private[_-]?key)\"\s*:\s*\")([^\"]{8,})(\")",
        r"\1<redacted>\3",
        redacted,
    )
    if "PRIVATE KEY" in redacted and "-----" in redacted:
        return "-----<redacted-private-key>-----"
    if re.fullmatch(r"\s*-----BEGIN [A-Z0-9 ]+-----\s*", redacted) or re.fullmatch(
        r"\s*-----END [A-Z0-9 ]+-----\s*", redacted
    ):
        return "-----<redacted-pem-boundary>-----"
    if re.fullmatch(r"\s*[A-Za-z0-9+/]{48,}={0,2}\s*", redacted):
        return "<redacted-secret-like-value>"
    return redacted


def _truncate_for_event(line: str, *, max_line_chars: int = MAX_STREAMED_LINE_CHARS) -> tuple[str, bool]:
    cleaned = line.rstrip("\r\n")
    if len(cleaned) <= max_line_chars:
        return cleaned, False
    return cleaned[:max_line_chars].rstrip() + " ...<truncated>", True


def _line_severity(line: str, stream_name: str) -> str:
    lowered = line.lower()
    if re.search(r"\b(error|exception|traceback|failed|fatal)\b", lowered):
        return "error"
    if stream_name == "stderr" or re.search(r"\b(warn|warning)\b", lowered):
        return "warning"
    return "info"


def _stream_line_limit(tool_name: str, stream_name: str, line: str, tool_log_config: dict[str, Any]) -> int:
    if not bool(tool_log_config.get("enabled", True)) or not line.strip():
        return 0
    normalized_tool = tool_name.lower()
    if stream_name == "stderr":
        return int(tool_log_config["safe_stdout_lines"])
    if normalized_tool in SENSITIVE_OR_BULK_STDOUT_TOOLS:
        return int(tool_log_config["noisy_stdout_lines"])
    return int(tool_log_config["safe_stdout_lines"])


def _run_with_live_output(
    command: list[str],
    *,
    cwd: Path | None,
    timeout: int,
    full_output: bool,
    phase: str,
    tool_name: str,
    emit_event: EventSink,
    tool_log_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    log_config = _resolve_tool_log_config(tool_log_config)
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    emitted_by_stream: dict[str, int] = {"stdout": 0, "stderr": 0}
    suppressed_by_stream: dict[str, int] = {"stdout": 0, "stderr": 0}
    lock = threading.Lock()

    def emit_line(stream_name: str, raw_line: str) -> None:
        line_limit = _stream_line_limit(tool_name, stream_name, raw_line, log_config)
        if line_limit <= 0:
            return
        with lock:
            if emitted_by_stream[stream_name] >= line_limit:
                suppressed_by_stream[stream_name] += 1
                return
            emitted_by_stream[stream_name] += 1
        safe_line = _redact_sensitive_for_event(raw_line) if log_config["redact_sensitive"] else raw_line
        line, truncated = _truncate_for_event(safe_line, max_line_chars=int(log_config["max_line_chars"]))
        emit_event(
            "tool.output",
            phase,
            f"{tool_name} · {stream_name}",
            line,
            tool_name,
            _line_severity(line, stream_name),
            {
                "stream": stream_name,
                "line": line,
                "truncated": truncated,
                "redacted": safe_line != raw_line,
            },
        )

    def reader(stream, stream_name: str, target: list[str]) -> None:
        try:
            for line in iter(stream.readline, ""):
                target.append(line)
                emit_line(stream_name, line)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    try:
        process = subprocess.Popen(
            command,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            bufsize=1,
        )
    except FileNotFoundError as exc:
        missing = str(command[0]) if command else str(exc.filename or "")
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": "",
            "stderr": f"missing executable: {missing}",
            "error": f"missing executable: {missing}",
        }

    threads: list[threading.Thread] = []
    if process.stdout is not None:
        threads.append(threading.Thread(target=reader, args=(process.stdout, "stdout", stdout_parts), daemon=True))
    if process.stderr is not None:
        threads.append(threading.Thread(target=reader, args=(process.stderr, "stderr", stderr_parts), daemon=True))
    for thread in threads:
        thread.start()

    timed_out = False
    try:
        exit_code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        exit_code = None
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    for thread in threads:
        thread.join(timeout=2)

    suppressed_count = sum(suppressed_by_stream.values())
    if suppressed_count:
        emit_event(
            "tool.output_suppressed",
            phase,
            f"Salida de {tool_name} resumida",
            f"Se omitieron {suppressed_count} lineas adicionales para no saturar el log en pantalla.",
            tool_name,
            "debug",
            {
                "suppressed_lines": suppressed_count,
                "max_streamed_lines": log_config["safe_stdout_lines"],
                "max_noisy_streamed_lines": log_config["noisy_stdout_lines"],
                "suppressed_by_stream": suppressed_by_stream,
            },
        )

    stdout = "".join(stdout_parts)
    stderr = "".join(stderr_parts)
    result = {
        "command": command,
        "ok": exit_code == 0 and not timed_out,
        "exit_code": exit_code,
        "stdout": stdout if full_output else legacy_server._truncate(stdout),
        "stderr": stderr if full_output else legacy_server._truncate(stderr),
    }
    if timed_out:
        result["error"] = f"timeout after {timeout}s"
    return result


@contextlib.contextmanager
def instrument_legacy_tools(
    emit_event: EventSink | None,
    *,
    phase: str,
    tool_log_config: dict[str, Any] | None = None,
) -> Iterator[None]:
    original_run = legacy_server._run
    original_run_full = legacy_server._run_full
    original_rewrite_persisted_analysis_paths = legacy_server._rewrite_persisted_analysis_paths
    original_run_materialization_phase = legacy_server._run_materialization_phase
    original_run_exhaustive_secret_scan = legacy_server._run_exhaustive_secret_scan
    original_persist_observable_raw_outputs = legacy_server._persist_observable_raw_outputs
    resolved_tool_log_config = _resolve_tool_log_config(tool_log_config)

    def _wrap_runner(name: str, fn):
        def wrapped(command: list[str], *args: Any, **kwargs: Any) -> dict[str, Any]:
            tool_name = Path(command[0]).name if command else name
            cwd = kwargs.get("cwd", args[0] if len(args) >= 1 else None)
            timeout = kwargs.get("timeout", args[1] if len(args) >= 2 else 300)
            if emit_event:
                emit_event(
                    "tool.started",
                    phase,
                    f"Ejecutando {tool_name}",
                    " ".join(command),
                    tool_name,
                    "info",
                    {"command": command},
                )
            if emit_event:
                result = _run_with_live_output(
                    command,
                    cwd=cwd,
                    timeout=int(timeout),
                    full_output=name == "_run_full",
                    phase=phase,
                    tool_name=tool_name,
                    emit_event=emit_event,
                    tool_log_config=resolved_tool_log_config,
                )
            else:
                result = fn(command, *args, **kwargs)
            if emit_event:
                emit_event(
                    "tool.finished",
                    phase,
                    f"{tool_name} finalizado",
                    f"exit_code={result.get('exit_code')}",
                    tool_name,
                    "info" if result.get("ok") else "warning",
                    {
                        "command": command,
                        "ok": result.get("ok"),
                        "exit_code": result.get("exit_code"),
                    },
                )
            return result

        return wrapped

    def _phase_event(
        kind: str,
        event_phase: str,
        title: str,
        message: str,
        severity: str = "info",
        payload: dict[str, Any] | None = None,
    ) -> None:
        if emit_event:
            emit_event(kind, event_phase, title, message, None, severity, payload)

    def wrapped_rewrite_persisted_analysis_paths(report: dict[str, Any], persisted_artifacts: dict[str, str]) -> None:
        persisted_dir = str((persisted_artifacts or {}).get("persisted_dir") or "")
        _phase_event(
            "job.phase_changed",
            "persisted",
            "Post-procesamiento persistido",
            "Reescribiendo rutas y preparando artefactos derivados.",
            payload={"persisted_dir": persisted_dir},
        )
        try:
            original_rewrite_persisted_analysis_paths(report, persisted_artifacts)
        except Exception as exc:
            _phase_event(
                "job.phase_failed",
                "persisted",
                "Falló el post-procesamiento persistido",
                str(exc),
                "error",
                {"persisted_dir": persisted_dir},
            )
            raise
        _phase_event(
            "job.phase_changed",
            "persisted",
            "Post-procesamiento persistido finalizado",
            "Rutas y artefactos derivados quedaron preparados.",
            payload={"persisted_dir": persisted_dir},
        )

    def wrapped_run_materialization_phase(*args: Any, **kwargs: Any) -> dict[str, Any]:
        artifact_type = str(kwargs.get("artifact_type") or phase)
        _phase_event(
            "job.phase_changed",
            "materialization",
            "Materialización post-persist",
            f"Evaluando materialización recursiva para {artifact_type}.",
            payload={"artifact_type": artifact_type},
        )
        result = original_run_materialization_phase(*args, **kwargs)
        coverage = dict(result.get("materialization_coverage") or {})
        _phase_event(
            "job.phase_changed",
            "materialization",
            "Materialización post-persist finalizada",
            (
                f"{int(coverage.get('materialized_files') or 0)} materializados, "
                f"{int(coverage.get('blocked_files') or 0)} bloqueados."
            ),
            payload=coverage,
        )
        return result

    def wrapped_run_exhaustive_secret_scan(*args: Any, **kwargs: Any) -> dict[str, Any]:
        artifact_type = str(kwargs.get("artifact_type") or phase)
        _phase_event(
            "job.phase_changed",
            "observable_extraction",
            "Escaneo post-persist de secretos",
            f"Analizando contenido persistido para {artifact_type}.",
            payload={"artifact_type": artifact_type},
        )
        result = original_run_exhaustive_secret_scan(*args, **kwargs)
        summary = dict(result.get("secret_scan_summary") or {})
        coverage = dict(result.get("secret_scan_coverage") or {})
        _phase_event(
            "job.phase_changed",
            "observable_extraction",
            "Escaneo post-persist de secretos finalizado",
            (
                f"{int(coverage.get('analyzed_files') or 0)} archivos analizados; "
                f"{int(summary.get('candidate_secrets_count') or 0)} secretos candidatos."
            ),
            payload={"summary": summary, "coverage": coverage},
        )
        return result

    def wrapped_persist_observable_raw_outputs(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _phase_event(
            "job.phase_changed",
            "observable_extraction",
            "Persistiendo observables raw",
            "Generando JSONL por bucket.",
        )
        result = original_persist_observable_raw_outputs(*args, **kwargs)
        raw_paths = result.get("observable_raw_paths") if isinstance(result, dict) else None
        _phase_event(
            "job.phase_changed",
            "observable_extraction",
            "Observables raw persistidos",
            f"Se generaron {len(raw_paths or {})} buckets raw.",
            payload={"observable_raw_paths": raw_paths or {}},
        )
        return result

    legacy_server._run = _wrap_runner("_run", original_run)
    legacy_server._run_full = _wrap_runner("_run_full", original_run_full)
    if emit_event:
        legacy_server._rewrite_persisted_analysis_paths = wrapped_rewrite_persisted_analysis_paths
        legacy_server._run_materialization_phase = wrapped_run_materialization_phase
        legacy_server._run_exhaustive_secret_scan = wrapped_run_exhaustive_secret_scan
        legacy_server._persist_observable_raw_outputs = wrapped_persist_observable_raw_outputs
    try:
        yield
    finally:
        legacy_server._run = original_run
        legacy_server._run_full = original_run_full
        legacy_server._rewrite_persisted_analysis_paths = original_rewrite_persisted_analysis_paths
        legacy_server._run_materialization_phase = original_run_materialization_phase
        legacy_server._run_exhaustive_secret_scan = original_run_exhaustive_secret_scan
        legacy_server._persist_observable_raw_outputs = original_persist_observable_raw_outputs


def run_legacy_analysis(
    *,
    artifact_path: Path,
    artifact_type: str,
    project_name: str,
    enable_external_tools: bool = False,
    emit_event: EventSink | None = None,
    runtime_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    lane_name = _lane_name_for_artifact_type(artifact_type)
    handler_map = {
        "apk_static_analysis": legacy_server.apk_static_analysis,
        "firmware_static_analysis": legacy_server.firmware_static_analysis,
        "elf_static_analysis": legacy_server.elf_static_analysis,
        "binary_smoke_test": legacy_server.binary_smoke_test,
    }
    handler = handler_map[lane_name]
    config = runtime_config or load_platform_config()["config"]
    with scoped_runtime_env(config):
        with instrument_legacy_tools(emit_event, phase=artifact_type, tool_log_config=config.get("tool_logs")):
            if lane_name == "apk_static_analysis":
                return handler(str(artifact_path), project_name, enable_external_tools=enable_external_tools)
            return handler(str(artifact_path), project_name)


def serialize_report_snapshot(report: dict[str, Any]) -> str:
    return json.dumps(
        {
            "artifact": report.get("artifact", {}),
            "summary": report.get("summary", {}),
            "scan": {
                "status": report.get("scan", {}).get("status"),
                "errors": report.get("scan", {}).get("errors", []),
                "tools_used": report.get("scan", {}).get("tools_used", []),
            },
        },
        ensure_ascii=True,
    )
