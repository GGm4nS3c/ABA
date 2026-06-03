from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class JobCreateResponse(BaseModel):
    job: dict[str, Any]


class JobCollectionResponse(BaseModel):
    items: list[dict[str, Any]]


class ProjectCreateRequest(BaseModel):
    name: str
    description: str = ""


class ProjectUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None


class ProjectResponse(BaseModel):
    project: dict[str, Any]


class ProjectCollectionResponse(BaseModel):
    items: list[dict[str, Any]]


class EmbeddedApkReviewRequest(BaseModel):
    apk_relative_path: str
    enable_intelligence: bool = False


class EmbeddedArtifactReviewRequest(BaseModel):
    relative_path: str
    enable_intelligence: bool = False


class JobEventCollectionResponse(BaseModel):
    items: list[dict[str, Any]]


class ArtifactCollectionResponse(BaseModel):
    items: list[dict[str, Any]]
    truncated: bool = False
    limit: int | None = None


class ArtifactSearchItemResponse(BaseModel):
    path: str
    relative_path: str
    size: int
    match_types: list[str]
    content_line: int | None = None
    content_snippet: str | None = None


class ArtifactSearchResponse(BaseModel):
    query: str
    items: list[ArtifactSearchItemResponse]


class ArtifactContentResponse(BaseModel):
    path: str
    relative_path: str
    size: int
    mime_type: str
    is_text: bool
    truncated: bool
    content: str | None = None


class ObservableBucketResponse(BaseModel):
    bucket: str
    view: str
    path: str | None = None
    relative_path: str | None = None
    total: int
    limit: int
    offset: int
    items: list[dict[str, Any]]


class DocumentResponse(BaseModel):
    name: str | None = None
    path: str
    kind: str
    content: str


class SkillDocumentResponse(BaseModel):
    name: str
    skill_md_path: str
    skill_md: str
    references: dict[str, str]


class SkillUpdateRequest(BaseModel):
    skill_md: str
    references: dict[str, str] = Field(default_factory=dict)


class DocumentUpdateRequest(BaseModel):
    content: str


class ExternalToolUpdateRequest(BaseModel):
    enabled: bool
