from __future__ import annotations

import json
import mimetypes
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlparse

import boto3

from scanner_core.settings import load_platform_config


@dataclass(slots=True)
class StoredArtifact:
    uri: str
    local_path: Path | None = None


class LocalArtifactStorage:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def save_upload(self, *, job_id: str, filename: str, stream: BinaryIO) -> StoredArtifact:
        dest = self.root / "uploads" / job_id / filename
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("wb") as handle:
            shutil.copyfileobj(stream, handle)
        return StoredArtifact(uri=f"fs://{dest}", local_path=dest)

    def save_local_file(self, *, job_id: str, source_path: Path, filename: str | None = None) -> StoredArtifact:
        dest_name = filename or source_path.name
        dest = self.root / "uploads" / job_id / dest_name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_path, dest)
        return StoredArtifact(uri=f"fs://{dest}", local_path=dest)

    def materialize(self, uri: str, workspace_dir: Path) -> Path:
        raw_path = Path(uri.removeprefix("fs://"))
        workspace_dir.mkdir(parents=True, exist_ok=True)
        dest = workspace_dir / raw_path.name
        shutil.copy2(raw_path, dest)
        return dest


class S3ArtifactStorage:
    def __init__(
        self,
        *,
        bucket: str,
        endpoint_url: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        secure: bool,
    ) -> None:
        self.bucket = bucket
        self.endpoint_url = endpoint_url if secure else endpoint_url.replace("https://", "http://")
        self.client = boto3.client(
            "s3",
            endpoint_url=self.endpoint_url,
            region_name=region,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
        )

    def save_upload(self, *, job_id: str, filename: str, stream: BinaryIO) -> StoredArtifact:
        key = f"uploads/{job_id}/{filename}"
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        self.client.upload_fileobj(stream, self.bucket, key, ExtraArgs={"ContentType": content_type})
        return StoredArtifact(uri=f"s3://{self.bucket}/{key}")

    def save_local_file(self, *, job_id: str, source_path: Path, filename: str | None = None) -> StoredArtifact:
        key_name = filename or source_path.name
        key = f"uploads/{job_id}/{key_name}"
        content_type = mimetypes.guess_type(key_name)[0] or "application/octet-stream"
        self.client.upload_file(str(source_path), self.bucket, key, ExtraArgs={"ContentType": content_type})
        return StoredArtifact(uri=f"s3://{self.bucket}/{key}")

    def materialize(self, uri: str, workspace_dir: Path) -> Path:
        parsed = urlparse(uri)
        bucket = parsed.netloc or self.bucket
        key = parsed.path.lstrip("/")
        workspace_dir.mkdir(parents=True, exist_ok=True)
        dest = workspace_dir / Path(key).name
        self.client.download_file(bucket, key, str(dest))
        return dest


def get_artifact_storage(config: dict | None = None):
    config = config or load_platform_config()["config"]
    storage = config["storage"]
    backend = str(storage["backend"]).lower()
    if backend == "s3":
        s3 = storage["s3"]
        return S3ArtifactStorage(
            bucket=str(s3["bucket"]),
            endpoint_url=str(s3["endpoint_url"]),
            region=str(s3["region"]),
            access_key_id=str(s3["access_key_id"]),
            secret_access_key=str(s3["secret_access_key"]),
            secure=bool(s3.get("secure", False)),
        )
    return LocalArtifactStorage(Path(str(storage["local_root"])).expanduser())


def list_result_files(results_dir: Path, *, max_items: int | None = None) -> list[dict[str, object]]:
    if not results_dir.exists():
        return []
    items: list[dict[str, object]] = []
    root = results_dir.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if not path.is_file():
                continue
            try:
                stat = path.stat()
            except OSError:
                continue
            items.append(
                {
                    "path": str(path),
                    "relative_path": str(path.relative_to(root)),
                    "size": stat.st_size,
                }
            )
            if max_items is not None and len(items) >= max_items:
                return items
    return items


def read_result_file(results_dir: Path, relative_path: str, *, limit_bytes: int = 200_000) -> dict[str, object]:
    if not results_dir.exists():
        raise FileNotFoundError("results_dir_not_found")
    target = (results_dir / relative_path).resolve()
    root = results_dir.resolve()
    if root not in target.parents and target != root:
        raise ValueError("artifact_path_outside_results")
    if not target.exists() or not target.is_file():
        raise FileNotFoundError("artifact_not_found")
    raw = target.read_bytes()
    preview = raw[:limit_bytes]
    try:
        text = preview.decode("utf-8")
        is_text = True
    except UnicodeDecodeError:
        text = ""
        is_text = False
    return {
        "path": str(target),
        "relative_path": str(target.relative_to(root)),
        "size": target.stat().st_size,
        "mime_type": mimetypes.guess_type(str(target))[0] or "application/octet-stream",
        "is_text": is_text,
        "truncated": len(raw) > limit_bytes,
        "content": text if is_text else None,
    }


def _artifact_record(root: Path, relative_path: str, *, match_types: set[str], content_line: int | None = None, content_snippet: str | None = None) -> dict[str, object]:
    target = (root / relative_path).resolve()
    return {
        "path": str(target),
        "relative_path": relative_path,
        "size": target.stat().st_size,
        "match_types": sorted(match_types),
        "content_line": content_line,
        "content_snippet": content_snippet,
    }


def _search_result_files_with_rg(results_dir: Path, query: str, *, max_results: int) -> list[dict[str, object]]:
    rg = shutil.which("rg")
    if not rg:
        return []

    query_lower = query.lower()
    matches: dict[str, dict[str, object]] = {}

    file_listing = subprocess.run(
        [rg, "--files", "-uuu"],
        cwd=results_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    for raw_line in file_listing.stdout.splitlines():
        relative_path = raw_line.strip()
        if not relative_path or query_lower not in relative_path.lower():
            continue
        matches[relative_path] = _artifact_record(
            results_dir.resolve(),
            relative_path,
            match_types={"filename"},
        )

    content_search = subprocess.run(
        [rg, "--json", "-n", "-m", "1", "--fixed-strings", "-S", "-uuu", "--", query, "."],
        cwd=results_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    for raw_line in content_search.stdout.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if payload.get("type") != "match":
            continue
        data = payload.get("data", {})
        path_info = data.get("path", {})
        relative_path = path_info.get("text")
        if not relative_path:
            continue
        if relative_path.startswith("./"):
            relative_path = relative_path[2:]
        line_text = str((data.get("lines") or {}).get("text") or "").strip()
        line_number = data.get("line_number")
        existing = matches.get(relative_path)
        if existing is None:
            matches[relative_path] = _artifact_record(
                results_dir.resolve(),
                relative_path,
                match_types={"content"},
                content_line=int(line_number) if isinstance(line_number, int) else None,
                content_snippet=line_text or None,
            )
            continue
        match_types = set(existing.get("match_types", []))
        match_types.add("content")
        existing["match_types"] = sorted(match_types)
        if line_text and not existing.get("content_snippet"):
            existing["content_snippet"] = line_text
        if isinstance(line_number, int) and existing.get("content_line") is None:
            existing["content_line"] = line_number

    items = list(matches.values())
    items.sort(key=lambda item: (0 if "content" in item.get("match_types", []) else 1, str(item["relative_path"])))
    return items[:max_results]


def _search_result_files_python(results_dir: Path, query: str, *, max_results: int) -> list[dict[str, object]]:
    root = results_dir.resolve()
    query_lower = query.lower()
    matches: dict[str, dict[str, object]] = {}

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative_path = str(path.relative_to(root))
        match_types: set[str] = set()
        content_line: int | None = None
        content_snippet: str | None = None

        if query_lower in relative_path.lower():
            match_types.add("filename")

        try:
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line_number, raw_line in enumerate(handle, start=1):
                    if query_lower in raw_line.lower():
                        match_types.add("content")
                        content_line = line_number
                        content_snippet = raw_line.strip() or None
                        break
        except OSError:
            pass

        if not match_types:
            continue

        matches[relative_path] = _artifact_record(
            root,
            relative_path,
            match_types=match_types,
            content_line=content_line,
            content_snippet=content_snippet,
        )

    items = list(matches.values())
    items.sort(key=lambda item: (0 if "content" in item.get("match_types", []) else 1, str(item["relative_path"])))
    return items[:max_results]


def search_result_files(results_dir: Path, query: str, *, max_results: int = 200) -> list[dict[str, object]]:
    if not results_dir.exists():
        return []
    normalized_query = query.strip()
    if not normalized_query:
        return []

    rg_matches = _search_result_files_with_rg(results_dir, normalized_query, max_results=max_results)
    if rg_matches:
        return rg_matches
    return _search_result_files_python(results_dir, normalized_query, max_results=max_results)
