from __future__ import annotations

import json
import mimetypes
import os
import uuid
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

DEFAULT_API_BASE_URL = "http://localhost:8001"
DEFAULT_TIMEOUT_SECONDS = 60
MAX_ARTIFACT_CONTENT_CHARS = 200_000


def _api_base_url() -> str:
    return (os.environ.get("SCANNER_DOCKER_API_BASE_URL") or DEFAULT_API_BASE_URL).strip().rstrip("/")


def _timeout_seconds() -> int:
    try:
        return max(1, int(os.environ.get("SCANNER_DOCKER_REQUEST_TIMEOUT_SECONDS") or DEFAULT_TIMEOUT_SECONDS))
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _decode_response(response: urllib.response.addinfourl) -> dict[str, Any]:
    body = response.read()
    text = body.decode("utf-8", errors="replace")
    parsed: Any = None
    if text:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
    return {
        "ok": 200 <= int(response.status) < 300,
        "status_code": int(response.status),
        "headers": dict(response.headers.items()),
        "json": parsed,
        "text": text if parsed is None else None,
    }


def _request(
    method: str,
    path: str,
    *,
    query: dict[str, Any] | None = None,
    json_payload: Any | None = None,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int | None = None,
) -> dict[str, Any]:
    base_url = _api_base_url()
    url = f"{base_url}{path}"
    if query:
        cleaned_query = {key: value for key, value in query.items() if value is not None}
        if cleaned_query:
            url = f"{url}?{urllib.parse.urlencode(cleaned_query)}"
    request_headers = dict(headers or {})
    request_body = body
    if json_payload is not None:
        request_body = _json_bytes(json_payload)
        request_headers.setdefault("Content-Type", "application/json")
    request_headers.setdefault("Accept", "application/json")
    req = urllib.request.Request(url, data=request_body, headers=request_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout or _timeout_seconds()) as response:
            result = _decode_response(response)
    except urllib.error.HTTPError as exc:
        result = _decode_response(exc)
        result["ok"] = False
    except Exception as exc:
        return {
            "ok": False,
            "status_code": None,
            "error": "docker_api_unreachable",
            "detail": str(exc),
            "api_base_url": base_url,
        }
    result["api_base_url"] = base_url
    return result


def _form_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _multipart_body(fields: dict[str, Any], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = f"----scanner-docker-{uuid.uuid4().hex}"
    parts: list[bytes] = []
    for key, value in fields.items():
        if value is None:
            continue
        parts.extend(
            [
                f"--{boundary}\r\n".encode("utf-8"),
                f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"),
                _form_value(value).encode("utf-8"),
                b"\r\n",
            ]
        )
    mime_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    parts.extend(
        [
            f"--{boundary}\r\n".encode("utf-8"),
            (
                f'Content-Disposition: form-data; name="{file_field}"; '
                f'filename="{file_path.name}"\r\n'
            ).encode("utf-8"),
            f"Content-Type: {mime_type}\r\n\r\n".encode("utf-8"),
            file_path.read_bytes(),
            b"\r\n",
            f"--{boundary}--\r\n".encode("utf-8"),
        ]
    )
    return b"".join(parts), boundary


def _upload_scan(
    *,
    artifact_path: str,
    project_name: str | None = None,
    project_id: str | None = None,
    artifact_type_hint: str | None = None,
    analysis_context: str | None = None,
    auto_analyze_embedded_artifacts: bool = False,
    enable_external_tools: bool | None = None,
    enable_intelligence: bool = False,
) -> dict[str, Any]:
    artifact = Path(artifact_path).expanduser().resolve()
    if not artifact.exists() or not artifact.is_file():
        return {"ok": False, "error": "artifact_not_found", "artifact_path": str(artifact)}
    if project_id:
        path = f"/api/v1/projects/{urllib.parse.quote(project_id)}/jobs"
        fields: dict[str, Any] = {}
    else:
        cleaned_project = (project_name or os.environ.get("SCANNER_DOCKER_DEFAULT_PROJECT") or "").strip()
        if not cleaned_project:
            return {"ok": False, "error": "project_name_or_project_id_required"}
        path = "/api/v1/jobs"
        fields = {"project_name": cleaned_project}
    fields.update(
        {
            "artifact_type_hint": artifact_type_hint,
            "analysis_context": analysis_context,
            "auto_analyze_embedded_artifacts": auto_analyze_embedded_artifacts,
            "enable_external_tools": enable_external_tools,
            "enable_intelligence": enable_intelligence,
        }
    )
    body, boundary = _multipart_body(fields, "artifact", artifact)
    return _request(
        "POST",
        path,
        body=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        timeout=max(_timeout_seconds(), 300),
    )


def _unwrap(response: dict[str, Any]) -> Any:
    if response.get("ok") and response.get("json") is not None:
        return response["json"]
    return response


mcp = FastMCP(
    "scanner-docker",
    instructions=(
        "Docker-backed ABA Scanner MCP. Use these tools to call the scanner API; "
        "do not run local reverse engineering binaries from this MCP."
    ),
)


@mcp.tool()
def docker_healthcheck() -> dict[str, Any]:
    """Check the Docker scanner API and return platform health."""
    response = _request("GET", "/api/v1/health")
    payload = response.get("json") if response.get("ok") else response
    return {
        "ok": bool(response.get("ok")),
        "mode": "docker_api",
        "api_base_url": _api_base_url(),
        "health": payload,
    }


@mcp.tool()
def list_projects() -> Any:
    """List projects registered in the scanner platform."""
    return _unwrap(_request("GET", "/api/v1/projects"))


@mcp.tool()
def create_project(name: str, description: str = "") -> Any:
    """Create a scanner project."""
    return _unwrap(_request("POST", "/api/v1/projects", json_payload={"name": name, "description": description}))


@mcp.tool()
def submit_scan(
    artifact_path: str,
    project_name: str = "",
    project_id: str = "",
    artifact_type_hint: str = "",
    analysis_context: str = "",
    auto_analyze_embedded_artifacts: bool = False,
    enable_external_tools: bool | None = None,
    enable_intelligence: bool = False,
) -> Any:
    """Upload an artifact and enqueue a Docker-backed scan job."""
    return _unwrap(
        _upload_scan(
            artifact_path=artifact_path,
            project_name=project_name or None,
            project_id=project_id or None,
            artifact_type_hint=artifact_type_hint or None,
            analysis_context=analysis_context or None,
            auto_analyze_embedded_artifacts=auto_analyze_embedded_artifacts,
            enable_external_tools=enable_external_tools,
            enable_intelligence=enable_intelligence,
        )
    )


@mcp.tool()
def job_status(job_id: str) -> Any:
    """Get a job status payload."""
    return _unwrap(_request("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}"))


@mcp.tool()
def job_events(job_id: str, tail: int = 100) -> Any:
    """Get recent job events in chronological order."""
    safe_tail = min(max(int(tail), 1), 5000)
    return _unwrap(_request("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}/events", query={"tail": safe_tail}))


@mcp.tool()
def cancel_job(job_id: str) -> Any:
    """Cancel a queued or running job."""
    return _unwrap(_request("POST", f"/api/v1/jobs/{urllib.parse.quote(job_id)}/cancel"))


@mcp.tool()
def get_report(job_id: str, compact: bool = True) -> Any:
    """Read report.json through the scanner API."""
    return _unwrap(
        _request("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}/report", query={"compact": str(bool(compact)).lower()})
    )


@mcp.tool()
def get_analysis(job_id: str, compact: bool = True) -> Any:
    """Read analysis.json through the scanner API."""
    return _unwrap(
        _request("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}/analysis", query={"compact": str(bool(compact)).lower()})
    )


@mcp.tool()
def list_artifacts(job_id: str) -> Any:
    """List persisted result artifacts for a job."""
    return _unwrap(_request("GET", f"/api/v1/jobs/{urllib.parse.quote(job_id)}/artifacts"))


@mcp.tool()
def read_artifact(job_id: str, relative_path: str) -> Any:
    """Read a persisted artifact by relative path."""
    response = _request(
        "GET",
        f"/api/v1/jobs/{urllib.parse.quote(job_id)}/artifacts/content",
        query={"path": relative_path},
    )
    payload = _unwrap(response)
    if isinstance(payload, dict) and isinstance(payload.get("content"), str):
        content = payload["content"]
        if len(content) > MAX_ARTIFACT_CONTENT_CHARS:
            payload = dict(payload)
            payload["content"] = content[:MAX_ARTIFACT_CONTENT_CHARS]
            payload["mcp_truncated"] = True
            payload["mcp_truncated_at_chars"] = MAX_ARTIFACT_CONTENT_CHARS
    return payload


@mcp.tool()
def search_artifacts(job_id: str, query: str) -> Any:
    """Search persisted artifacts by filename or text content."""
    return _unwrap(
        _request(
            "GET",
            f"/api/v1/jobs/{urllib.parse.quote(job_id)}/artifacts/search",
            query={"q": query},
        )
    )


@mcp.tool()
def get_observables(job_id: str, bucket: str, view: str = "cleaned", limit: int = 100, offset: int = 0) -> Any:
    """Read a paginated observable bucket view."""
    return _unwrap(
        _request(
            "GET",
            f"/api/v1/jobs/{urllib.parse.quote(job_id)}/observables/{urllib.parse.quote(bucket)}",
            query={"view": view, "limit": limit, "offset": offset},
        )
    )


@mcp.tool()
def review_embedded_apk(job_id: str, apk_relative_path: str, enable_intelligence: bool = False) -> Any:
    """Create a review job for a firmware-discovered APK."""
    return _unwrap(
        _request(
            "POST",
            f"/api/v1/jobs/{urllib.parse.quote(job_id)}/firmware-apks/review",
            json_payload={"apk_relative_path": apk_relative_path, "enable_intelligence": enable_intelligence},
        )
    )


@mcp.tool()
def review_embedded_artifact(job_id: str, relative_path: str, enable_intelligence: bool = False) -> Any:
    """Create a review job for a firmware-discovered embedded artifact."""
    return _unwrap(
        _request(
            "POST",
            f"/api/v1/jobs/{urllib.parse.quote(job_id)}/firmware-artifacts/review",
            json_payload={"relative_path": relative_path, "enable_intelligence": enable_intelligence},
        )
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
