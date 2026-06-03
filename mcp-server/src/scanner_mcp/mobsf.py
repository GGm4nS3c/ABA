from __future__ import annotations

import copy
import json
import mimetypes
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import yaml

SCANNER_ROOT = Path(os.environ.get("SCANNER_REPO_ROOT") or Path(__file__).resolve().parents[3]).expanduser().resolve()
MOBSF_CONFIG_DIR = Path(os.environ.get("SCANNER_CONFIG_DIR") or SCANNER_ROOT / "config").expanduser().resolve()
MOBSF_LOCAL_CONFIG_PATH = MOBSF_CONFIG_DIR / "mobsf.local.yaml"
MOBSF_EXAMPLE_CONFIG_PATH = MOBSF_CONFIG_DIR / "mobsf.example.yaml"

DEFAULT_MOBSF_CONFIG: dict[str, Any] = {
    "mode": "auto",
    "docker": {
        "image": "opensecurity/mobile-security-framework-mobsf:latest",
        "container_name": "scanner-mobsf",
        "base_url": "http://127.0.0.1:8000",
        "startup_timeout_seconds": 300,
        "request_timeout_seconds": 120,
        "auto_pull": True,
        "auto_start": True,
        "username": "mobsf",
        "password": "mobsf",
        "api_key": "",
    },
    "external": {
        "base_url": "",
        "api_key": "",
    },
    "analysis": {
        "export_pdf": False,
        "fetch_scorecard": True,
        "report_poll_enabled": True,
        "report_poll_interval_seconds": 10,
        "report_poll_timeout_seconds": 900,
        "report_poll_request_timeout_seconds": 30,
    },
    "dynamic": {
        "enabled": False,
        "analyzer_identifier": "",
        "host_gateway": False,
    },
}

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_config_vars(value: Any) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            return os.environ.get(match.group(1), "")

        return _ENV_PATTERN.sub(replace, value)
    if isinstance(value, list):
        return [_expand_config_vars(item) for item in value]
    if isinstance(value, dict):
        return {key: _expand_config_vars(item) for key, item in value.items()}
    return value


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(merged.get(key), dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _run_command(command: list[str], *, timeout: int = 300) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "ok": completed.returncode == 0,
            "exit_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "ok": False,
            "exit_code": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "error": f"timeout after {timeout}s",
        }


def _safe_int(value: Any, default: int, *, minimum: int = 0) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, parsed)


def _normalize_base_url(value: str) -> str:
    return value.strip().rstrip("/")


def load_mobsf_config(config_path: Path | None = None) -> dict[str, Any]:
    config_path = config_path or MOBSF_LOCAL_CONFIG_PATH
    errors: list[str] = []
    raw: dict[str, Any] = {}

    if config_path.exists():
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            parsed = {}
            errors.append(f"invalid_yaml: {exc}")
        if not isinstance(parsed, dict):
            errors.append("config_root_must_be_mapping")
        else:
            raw = parsed

    config = _expand_config_vars(_deep_merge(DEFAULT_MOBSF_CONFIG, raw))
    mode = config.get("mode")
    if mode not in {"auto", "docker", "external"}:
        errors.append(f"invalid_mode: {mode}")
        config["mode"] = "auto"

    for section_name in ("docker", "external"):
        section = config.get(section_name, {})
        if not isinstance(section, dict):
            errors.append(f"{section_name}_section_must_be_mapping")
            config[section_name] = copy.deepcopy(DEFAULT_MOBSF_CONFIG[section_name])
            continue
        base_url = str(section.get("base_url") or "")
        config[section_name]["base_url"] = _normalize_base_url(base_url)
        api_key = str(section.get("api_key") or "")
        config[section_name]["api_key"] = api_key.strip()

    return {
        "ok": not errors,
        "exists": config_path.exists(),
        "path": str(config_path),
        "config": config,
        "errors": errors,
    }


def resolve_mobsf_backend(config: dict[str, Any]) -> dict[str, Any]:
    mode = str(config.get("mode") or "auto")
    external = config.get("external", {})
    docker = config.get("docker", {})
    external_ready = bool(external.get("base_url")) and bool(external.get("api_key"))
    selected_mode = mode
    if mode == "auto":
        selected_mode = "external" if external_ready else "docker"

    section = external if selected_mode == "external" else docker
    analysis = config.get("analysis", {}) if isinstance(config.get("analysis"), dict) else {}
    return {
        "mode": selected_mode,
        "base_url": _normalize_base_url(str(section.get("base_url") or "")),
        "api_key": str(section.get("api_key") or "").strip(),
        "username": str(docker.get("username") or ""),
        "password": str(docker.get("password") or ""),
        "docker_image": str(docker.get("image") or ""),
        "container_name": str(docker.get("container_name") or "scanner-mobsf"),
        "startup_timeout_seconds": int(docker.get("startup_timeout_seconds") or 300),
        "request_timeout_seconds": int(docker.get("request_timeout_seconds") or 120),
        "auto_pull": bool(docker.get("auto_pull")),
        "auto_start": bool(docker.get("auto_start")),
        "export_pdf": bool(analysis.get("export_pdf")),
        "fetch_scorecard": bool(analysis.get("fetch_scorecard", True)),
        "report_poll_enabled": bool(analysis.get("report_poll_enabled", True)),
        "report_poll_interval_seconds": _safe_int(analysis.get("report_poll_interval_seconds"), 10, minimum=0),
        "report_poll_timeout_seconds": _safe_int(analysis.get("report_poll_timeout_seconds"), 900, minimum=1),
        "report_poll_request_timeout_seconds": _safe_int(
            analysis.get("report_poll_request_timeout_seconds"),
            30,
            minimum=1,
        ),
        "dynamic_enabled": bool(config.get("dynamic", {}).get("enabled")),
        "dynamic_analyzer_identifier": str(config.get("dynamic", {}).get("analyzer_identifier") or ""),
        "dynamic_host_gateway": bool(config.get("dynamic", {}).get("host_gateway")),
    }


def docker_probe(run_command=_run_command) -> dict[str, Any]:
    path = shutil.which("docker")
    result: dict[str, Any] = {
        "available": bool(path),
        "path": path,
    }
    if path:
        result["probe"] = run_command(["docker", "--version"], timeout=60)
    return result


def docker_container_status(container_name: str, run_command=_run_command) -> dict[str, Any]:
    inspect = run_command(
        ["docker", "inspect", "--format", "{{json .State}}", container_name],
        timeout=30,
    )
    if not inspect["ok"]:
        return {
            "exists": False,
            "running": False,
            "details": None,
            "inspect": inspect,
        }
    try:
        details = json.loads(inspect.get("stdout") or "{}")
    except json.JSONDecodeError:
        details = {}
    return {
        "exists": True,
        "running": bool(details.get("Running")),
        "details": details,
        "inspect": inspect,
    }


def _encode_form(fields: dict[str, str]) -> tuple[bytes, str]:
    body = urllib.parse.urlencode(fields).encode("utf-8")
    return body, "application/x-www-form-urlencoded"


def _encode_multipart_form(
    *,
    fields: dict[str, str],
    files: dict[str, tuple[str, bytes, str]],
) -> tuple[bytes, str]:
    boundary = f"----scanner-mobsf-{uuid.uuid4().hex}"
    body = bytearray()
    for key, value in fields.items():
        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
        body.extend(str(value).encode("utf-8"))
        body.extend(b"\r\n")
    for field_name, (filename, content, content_type) in files.items():
        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode("utf-8")
        )
        body.extend(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
        body.extend(content)
        body.extend(b"\r\n")
    body.extend(f"--{boundary}--\r\n".encode("utf-8"))
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response_body = response.read()
            return {
                "ok": 200 <= response.status < 300,
                "status_code": response.status,
                "headers": dict(response.headers.items()),
                "body": response_body,
                "text": response_body.decode("utf-8", errors="ignore"),
            }
    except urllib.error.HTTPError as exc:
        response_body = exc.read()
        return {
            "ok": False,
            "status_code": exc.code,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body": response_body,
            "text": response_body.decode("utf-8", errors="ignore"),
            "error": str(exc),
        }
    except urllib.error.URLError as exc:
        return {
            "ok": False,
            "status_code": None,
            "headers": {},
            "body": b"",
            "text": "",
            "error": str(exc),
        }
    except (TimeoutError, OSError, ValueError) as exc:
        return {
            "ok": False,
            "status_code": None,
            "headers": {},
            "body": b"",
            "text": "",
            "error": str(exc),
        }


def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 120,
    request_func=_http_request,
) -> dict[str, Any]:
    try:
        result = request_func(method, url, headers=headers, body=body, timeout=timeout)
    except Exception as exc:
        result = {
            "ok": False,
            "status_code": None,
            "headers": {},
            "body": b"",
            "text": "",
            "error": str(exc),
        }
    result = _json_safe(result)
    parsed: Any = None
    if result.get("text"):
        try:
            parsed = json.loads(result["text"])
        except json.JSONDecodeError:
            parsed = None
    result["json"] = parsed
    return result


def _is_mobsf_report_json(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("error") and not any(payload.get(key) for key in ("app_name", "file_name", "package_name")):
        return False
    report_markers = {
        "app_name",
        "app_type",
        "file_name",
        "package_name",
        "permissions",
        "manifest_analysis",
        "code_analysis",
        "appsec",
    }
    return any(key in payload for key in report_markers)


def _summarize_http_response(response: dict[str, Any]) -> dict[str, Any]:
    parsed = response.get("json")
    summary: dict[str, Any] = {
        "ok": bool(response.get("ok")),
        "status_code": response.get("status_code"),
    }
    if response.get("error"):
        summary["error"] = str(response.get("error"))[:300]
    if isinstance(parsed, dict):
        summary["json_keys"] = sorted(str(key) for key in parsed.keys())[:20]
    elif parsed is not None:
        summary["json_type"] = type(parsed).__name__
    return summary


def _poll_mobsf_report_json(
    *,
    base_url: str,
    headers: dict[str, str],
    body: bytes,
    content_type: str,
    timeout_seconds: int,
    interval_seconds: int,
    request_timeout_seconds: int,
    request_func,
    sleep_func,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    attempts: list[dict[str, Any]] = []
    attempt_count = 0
    last_response: dict[str, Any] | None = None
    while True:
        attempt_count += 1
        response = _http_json(
            "POST",
            urljoin(base_url + "/", "api/v1/report_json"),
            headers={**headers, "Content-Type": content_type},
            body=body,
            timeout=request_timeout_seconds,
            request_func=request_func,
        )
        last_response = response
        summary = _summarize_http_response(response)
        summary["attempt"] = attempt_count
        attempts.append(summary)
        if response.get("ok") and _is_mobsf_report_json(response.get("json")):
            return {
                "ok": True,
                "response": response,
                "attempts": attempts,
                "attempt_count": attempt_count,
                "timed_out": False,
            }
        if time.monotonic() >= deadline:
            return {
                "ok": False,
                "response": last_response,
                "attempts": attempts,
                "attempt_count": attempt_count,
                "timed_out": True,
                "error": f"report poll timeout after {timeout_seconds}s",
            }
        if interval_seconds > 0:
            sleep_func(interval_seconds)


def _wait_for_mobsf(
    base_url: str,
    *,
    timeout_seconds: int,
    request_timeout_seconds: int,
    request_func=_http_request,
) -> dict[str, Any]:
    deadline = time.time() + timeout_seconds
    urls = [
        urljoin(base_url + "/", "api_docs"),
        base_url,
    ]
    attempts: list[dict[str, Any]] = []
    while time.time() < deadline:
        for url in urls:
            response = request_func("GET", url, timeout=request_timeout_seconds)
            attempts.append(
                {
                    "url": url,
                    "ok": response.get("ok", False),
                    "status_code": response.get("status_code"),
                    "error": response.get("error"),
                }
            )
            if response.get("ok"):
                return {
                    "ok": True,
                    "url": url,
                    "attempts": attempts,
                }
        time.sleep(2)
    return {
        "ok": False,
        "url": urls[0],
        "attempts": attempts,
        "error": f"timeout after {timeout_seconds}s",
    }


def _ensure_local_mobsf(
    backend: dict[str, Any],
    *,
    run_command=_run_command,
    request_func=_http_request,
    allow_start: bool,
) -> dict[str, Any]:
    docker = docker_probe(run_command=run_command)
    result: dict[str, Any] = {
        "ok": False,
        "docker": docker,
        "container": None,
        "startup": None,
        "readiness": None,
        "errors": [],
    }
    if not docker["available"]:
        result["errors"].append("docker_not_available")
        return result

    container = docker_container_status(backend["container_name"], run_command=run_command)
    result["container"] = container
    if not container["running"]:
        if not allow_start:
            result["errors"].append("container_not_running")
            return result
        if backend["auto_pull"]:
            result["pull"] = run_command(["docker", "pull", backend["docker_image"]], timeout=1800)
            if not result["pull"]["ok"]:
                result["errors"].append("docker_pull_failed")
                return result
        if container["exists"]:
            result["cleanup"] = run_command(
                ["docker", "rm", "-f", backend["container_name"]],
                timeout=60,
            )
        parsed = urlparse(backend["base_url"])
        host_port = parsed.port or 8000
        command = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            backend["container_name"],
            "-p",
            f"{host_port}:8000",
        ]
        if backend["dynamic_host_gateway"]:
            command.extend(["--add-host", "host.docker.internal:host-gateway"])
        command.append(backend["docker_image"])
        startup = run_command(command, timeout=300)
        result["startup"] = startup
        if not startup["ok"]:
            result["errors"].append("docker_run_failed")
            return result

    readiness = _wait_for_mobsf(
        backend["base_url"],
        timeout_seconds=backend["startup_timeout_seconds"],
        request_timeout_seconds=backend["request_timeout_seconds"],
        request_func=request_func,
    )
    result["readiness"] = readiness
    result["ok"] = readiness["ok"]
    if not readiness["ok"]:
        result["errors"].append("mobsf_not_reachable")
    return result


def mobsf_healthcheck_data(
    *,
    config_path: Path | None = None,
    run_command=_run_command,
    request_func=_http_request,
    allow_start: bool = False,
) -> dict[str, Any]:
    config_status = load_mobsf_config(config_path=config_path)
    config = config_status["config"]
    backend = resolve_mobsf_backend(config)
    errors = list(config_status["errors"])
    ready: dict[str, Any] | None = None
    reachable = False

    if backend["mode"] == "docker":
        ready = _ensure_local_mobsf(
            backend,
            run_command=run_command,
            request_func=request_func,
            allow_start=allow_start and backend["auto_start"],
        )
        reachable = bool(ready["ok"])
        errors.extend(ready["errors"])
    else:
        readiness = _wait_for_mobsf(
            backend["base_url"],
            timeout_seconds=min(backend["startup_timeout_seconds"], 15),
            request_timeout_seconds=backend["request_timeout_seconds"],
            request_func=request_func,
        )
        ready = {"ok": readiness["ok"], "readiness": readiness, "errors": []}
        reachable = bool(readiness["ok"])
        if not reachable:
            errors.append("mobsf_not_reachable")

    api_key_present = bool(backend["api_key"])
    if not api_key_present:
        errors.append("api_key_missing")

    dynamic_ready = False
    if config.get("dynamic", {}).get("enabled"):
        dynamic_ready = bool(config.get("dynamic", {}).get("analyzer_identifier"))

    return {
        "ok": config_status["ok"] and reachable and api_key_present,
        "config_ok": config_status["ok"],
        "config_exists": config_status["exists"],
        "config_path": config_status["path"],
        "selected_mode": backend["mode"],
        "backend": backend,
        "docker": ready.get("docker") if isinstance(ready, dict) else None,
        "container": ready.get("container") if isinstance(ready, dict) else None,
        "reachable": reachable,
        "api_key_present": api_key_present,
        "dynamic_ready": dynamic_ready,
        "errors": errors,
        "details": ready,
    }


def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore")
    if isinstance(value, bytearray):
        return bytes(value).decode("utf-8", errors="ignore")
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [_json_safe(item) for item in value]
    return value


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(_json_safe(payload), indent=2, ensure_ascii=True), encoding="utf-8")


def _mobsf_api_headers(api_key: str) -> dict[str, str]:
    return {
        "Authorization": api_key,
    }


def run_mobsf_static_analysis(
    apk_path: Path,
    run_dir: Path,
    *,
    config_path: Path | None = None,
    run_command=_run_command,
    request_func=_http_request,
    sleep_func=time.sleep,
) -> dict[str, Any]:
    health = mobsf_healthcheck_data(
        config_path=config_path,
        run_command=run_command,
        request_func=request_func,
        allow_start=True,
    )
    artifacts = {
        "mobsf_upload": str(run_dir / "mobsf-upload.json"),
        "mobsf_scan": str(run_dir / "mobsf-scan.json"),
        "mobsf_report_json": str(run_dir / "mobsf-report.json"),
        "mobsf_scorecard": str(run_dir / "mobsf-scorecard.json"),
        "mobsf_pdf_report": str(run_dir / "mobsf-report.pdf"),
    }
    result: dict[str, Any] = {
        "ok": False,
        "backend": health["backend"],
        "healthcheck": health,
        "artifacts": artifacts,
        "errors": list(health["errors"]),
        "warnings": [],
        "raw_results": {
            "healthcheck": health,
        },
        "report_json": {},
    }
    if not health["reachable"] or not health["api_key_present"] or not health["config_ok"]:
        return result

    backend = health["backend"]
    timeout = backend["request_timeout_seconds"]
    headers = _mobsf_api_headers(backend["api_key"])
    mime_type = mimetypes.guess_type(apk_path.name)[0] or "application/vnd.android.package-archive"
    upload_body, upload_content_type = _encode_multipart_form(
        fields={},
        files={"file": (apk_path.name, apk_path.read_bytes(), mime_type)},
    )
    upload_response = _http_json(
        "POST",
        urljoin(backend["base_url"] + "/", "api/v1/upload"),
        headers={**headers, "Content-Type": upload_content_type},
        body=upload_body,
        timeout=timeout,
        request_func=request_func,
    )
    result["raw_results"]["upload"] = upload_response
    _write_json(Path(artifacts["mobsf_upload"]), upload_response.get("json") or upload_response)
    if not upload_response["ok"] or not isinstance(upload_response.get("json"), dict):
        result["errors"].append("upload_failed")
        return result

    upload_json = upload_response["json"]
    file_hash = str(upload_json.get("hash") or "").strip()
    file_name = str(upload_json.get("file_name") or apk_path.name)
    if not file_hash:
        result["errors"].append("upload_missing_hash")
        return result

    scan_body, scan_content_type = _encode_form(
        {
            "scan_type": "apk",
            "file_name": file_name,
            "hash": file_hash,
        }
    )
    scan_timeout = backend["report_poll_request_timeout_seconds"] if backend["report_poll_enabled"] else timeout
    scan_response = _http_json(
        "POST",
        urljoin(backend["base_url"] + "/", "api/v1/scan"),
        headers={**headers, "Content-Type": scan_content_type},
        body=scan_body,
        timeout=scan_timeout,
        request_func=request_func,
    )
    result["raw_results"]["scan"] = scan_response
    _write_json(Path(artifacts["mobsf_scan"]), scan_response.get("json") or scan_response)
    if not scan_response["ok"] and not backend["report_poll_enabled"]:
        result["errors"].append("scan_failed")
        return result
    if not scan_response["ok"]:
        result["warnings"].append("scan_request_failed_or_timed_out; polling report_json by hash")

    report_body, report_content_type = _encode_form({"hash": file_hash})
    if backend["report_poll_enabled"]:
        poll_result = _poll_mobsf_report_json(
            base_url=backend["base_url"],
            headers=headers,
            body=report_body,
            content_type=report_content_type,
            timeout_seconds=backend["report_poll_timeout_seconds"],
            interval_seconds=backend["report_poll_interval_seconds"],
            request_timeout_seconds=backend["report_poll_request_timeout_seconds"],
            request_func=request_func,
            sleep_func=sleep_func,
        )
        result["raw_results"]["report_poll"] = {
            "enabled": True,
            "attempt_count": poll_result.get("attempt_count", 0),
            "timed_out": bool(poll_result.get("timed_out")),
            "error": poll_result.get("error"),
            "attempts": poll_result.get("attempts", []),
        }
        report_response = poll_result.get("response") or {}
    else:
        report_response = _http_json(
            "POST",
            urljoin(backend["base_url"] + "/", "api/v1/report_json"),
            headers={**headers, "Content-Type": report_content_type},
            body=report_body,
            timeout=timeout,
            request_func=request_func,
        )
        result["raw_results"]["report_poll"] = {"enabled": False}
    result["raw_results"]["report_json"] = report_response
    _write_json(Path(artifacts["mobsf_report_json"]), report_response.get("json") or report_response)
    if not report_response.get("ok") or not _is_mobsf_report_json(report_response.get("json")):
        result["errors"].append("report_json_failed")
        if backend["report_poll_enabled"]:
            result["errors"].append("report_poll_timeout" if result["raw_results"]["report_poll"].get("timed_out") else "report_poll_failed")
        return result

    result["report_json"] = report_response["json"]

    if backend["fetch_scorecard"]:
        scorecard_response = _http_json(
            "POST",
            urljoin(backend["base_url"] + "/", "api/v1/scorecard"),
            headers={**headers, "Content-Type": report_content_type},
            body=report_body,
            timeout=timeout,
            request_func=request_func,
        )
        result["raw_results"]["scorecard"] = scorecard_response
        _write_json(Path(artifacts["mobsf_scorecard"]), scorecard_response.get("json") or scorecard_response)

    if backend["export_pdf"]:
        pdf_response = request_func(
            "POST",
            urljoin(backend["base_url"] + "/", "api/v1/download_pdf"),
            headers={**headers, "Content-Type": report_content_type},
            body=report_body,
            timeout=timeout,
        )
        result["raw_results"]["pdf"] = {
            "ok": pdf_response.get("ok", False),
            "status_code": pdf_response.get("status_code"),
            "headers": pdf_response.get("headers", {}),
            "error": pdf_response.get("error"),
        }
        if pdf_response.get("ok"):
            Path(artifacts["mobsf_pdf_report"]).write_bytes(pdf_response.get("body", b""))

    result["ok"] = True
    return result
