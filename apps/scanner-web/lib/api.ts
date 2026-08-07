import type {
  ArtifactContent,
  ArtifactItem,
  ArtifactSearchItem,
  DocumentPayload,
  Job,
  ObservableBucketKey,
  ObservableBucketResponse,
  ObservableBucketView,
  Project,
  RuntimeOverview
} from "@/lib/types";
import type { JobEvent } from "@/lib/types";

const API_BASE =
  typeof window === "undefined"
    ? process.env.INTERNAL_API_BASE_URL ?? process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8001"
    : process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8001";

export function apiUrl(path: string): string {
  return `${API_BASE}${path}`;
}

async function apiErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const payload = await response.json();
    if (typeof payload?.detail === "string") {
      return payload.detail;
    }
    if (typeof payload?.detail?.message === "string") {
      return payload.detail.message;
    }
    if (typeof payload?.message === "string") {
      return payload.message;
    }
  } catch {
    // Fall back to the caller-provided message.
  }
  return fallback;
}

export async function fetchJobs(): Promise<Job[]> {
  const response = await fetch(apiUrl("/api/v1/jobs"), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load jobs");
  }
  const payload = await response.json();
  return payload.items ?? [];
}

export async function fetchProjects(): Promise<Project[]> {
  const response = await fetch(apiUrl("/api/v1/projects"), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load projects");
  }
  const payload = await response.json();
  return payload.items ?? [];
}

export async function fetchProject(projectId: string): Promise<Project> {
  const response = await fetch(apiUrl(`/api/v1/projects/${projectId}`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load project");
  }
  const payload = await response.json();
  return payload.project;
}

export async function fetchProjectJobs(projectId: string): Promise<Job[]> {
  const response = await fetch(apiUrl(`/api/v1/projects/${projectId}/jobs`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load project jobs");
  }
  const payload = await response.json();
  return payload.items ?? [];
}

export async function fetchJob(jobId: string): Promise<Job> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load job");
  }
  return response.json();
}

export async function fetchJobEvents(jobId: string, options?: { tail?: number }): Promise<JobEvent[]> {
  const searchParams = new URLSearchParams();
  if (options?.tail) {
    searchParams.set("tail", String(options.tail));
  }
  const query = searchParams.toString();
  const suffix = query ? `?${query}` : "";
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/events${suffix}`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load job events");
  }
  const payload = await response.json();
  return payload.items ?? [];
}

export async function fetchAnalysis(jobId: string): Promise<Record<string, unknown>> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/analysis?compact=true&presentation_filters=true`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load analysis");
  }
  return response.json();
}

export async function fetchArtifacts(jobId: string): Promise<ArtifactItem[]> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/artifacts`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load artifacts");
  }
  const payload = await response.json();
  return payload.items ?? [];
}

export async function fetchArtifactContent(jobId: string, relativePath: string): Promise<ArtifactContent> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/artifacts/content?path=${encodeURIComponent(relativePath)}`), {
    cache: "no-store"
  });
  if (!response.ok) {
    throw new Error("Failed to load artifact content");
  }
  return response.json();
}

export async function searchArtifacts(jobId: string, query: string): Promise<ArtifactSearchItem[]> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/artifacts/search?q=${encodeURIComponent(query)}`), {
    cache: "no-store"
  });
  if (!response.ok) {
    throw new Error("Failed to search artifacts");
  }
  const payload = await response.json();
  return payload.items ?? [];
}

export async function fetchReport(jobId: string): Promise<Record<string, unknown>> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/report?compact=true&presentation_filters=true`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load report");
  }
  return response.json();
}

export async function fetchObservableBucket(
  jobId: string,
  bucket: ObservableBucketKey,
  view: ObservableBucketView,
  limit = 100,
  offset = 0
): Promise<ObservableBucketResponse> {
  const params = new URLSearchParams({
    view,
    limit: String(limit),
    offset: String(offset),
    presentation_filters: view === "cleaned" || view === "ai_selected" || view === "ai_discarded" ? "true" : "false"
  });
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/observables/${bucket}?${params.toString()}`), {
    cache: "no-store"
  });
  if (!response.ok) {
    throw new Error("Failed to load observable bucket");
  }
  return response.json();
}

export async function fetchDocument(kind: "scanner" | "mobsf" | "tools" | "platform"): Promise<DocumentPayload> {
  const response = await fetch(apiUrl(`/api/v1/settings/${kind}`), { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`Failed to load ${kind}`);
  }
  return response.json();
}

export async function createProject(name: string, description: string): Promise<Project> {
  const response = await fetch(apiUrl("/api/v1/projects"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, description })
  });
  if (!response.ok) {
    throw new Error("Failed to create project");
  }
  const payload = await response.json();
  return payload.project;
}

export async function updateProject(projectId: string, values: { name?: string; description?: string }): Promise<Project> {
  const response = await fetch(apiUrl(`/api/v1/projects/${projectId}`), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(values)
  });
  if (!response.ok) {
    throw new Error("Failed to update project");
  }
  const payload = await response.json();
  return payload.project;
}

export async function deleteProject(projectId: string): Promise<void> {
  const response = await fetch(apiUrl(`/api/v1/projects/${projectId}`), { method: "DELETE" });
  if (!response.ok) {
    throw new Error(await apiErrorMessage(response, "Failed to delete project"));
  }
}

export async function createProjectJob(
  projectId: string,
  input: { analysisContext?: string; autoAnalyzeEmbeddedArtifacts?: boolean; enableIntelligence?: boolean; file: File }
): Promise<Job> {
  const form = new FormData();
  form.append("analysis_context", input.analysisContext ?? "");
  form.append("auto_analyze_embedded_artifacts", input.autoAnalyzeEmbeddedArtifacts ? "true" : "false");
  form.append("enable_intelligence", input.enableIntelligence ? "true" : "false");
  form.append("artifact", input.file);
  const response = await fetch(apiUrl(`/api/v1/projects/${projectId}/jobs`), {
    method: "POST",
    body: form
  });
  if (!response.ok) {
    throw new Error(await response.text());
  }
  const payload = await response.json();
  return payload.job;
}

export async function createFirmwareEmbeddedApkReview(
  jobId: string,
  apkRelativePath: string,
  options: { enableIntelligence?: boolean } = {}
): Promise<Job> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/firmware-apks/review`), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      apk_relative_path: apkRelativePath,
      enable_intelligence: Boolean(options.enableIntelligence)
    })
  });
  if (!response.ok) {
    let detail = "Failed to create embedded APK review job";
    try {
      const payload = await response.json();
      if (typeof payload?.detail === "string") {
        detail = payload.detail;
      } else if (payload?.detail?.reason) {
        detail = String(payload.detail.reason);
      }
    } catch {
      // no-op
    }
    throw new Error(detail);
  }
  const payload = await response.json();
  return payload.job;
}

export async function createFirmwareEmbeddedArtifactReview(
  jobId: string,
  relativePath: string,
  options: { enableIntelligence?: boolean } = {}
): Promise<Job> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/firmware-artifacts/review`), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      relative_path: relativePath,
      enable_intelligence: Boolean(options.enableIntelligence)
    })
  });
  if (!response.ok) {
    let detail = "Failed to create embedded artifact review job";
    try {
      const payload = await response.json();
      if (typeof payload?.detail === "string") {
        detail = payload.detail;
      } else if (payload?.detail?.reason) {
        detail = String(payload.detail.reason);
      }
    } catch {
      // no-op
    }
    throw new Error(detail);
  }
  const payload = await response.json();
  return payload.job;
}

export async function updateDocument(kind: "scanner" | "mobsf" | "tools" | "platform", content: string): Promise<DocumentPayload> {
  const response = await fetch(apiUrl(`/api/v1/settings/${kind}`), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content })
  });
  if (!response.ok) {
    throw new Error(`Failed to update ${kind}`);
  }
  return response.json();
}

export async function updateExternalToolEnabled(toolName: string, enabled: boolean): Promise<{ name: string; enabled: boolean }> {
  const response = await fetch(apiUrl(`/api/v1/settings/external-tools/${toolName}`), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled })
  });
  if (!response.ok) {
    throw new Error(`Failed to update external tool ${toolName}`);
  }
  const payload = await response.json();
  return payload.tool;
}

export async function fetchSkills(): Promise<Record<string, unknown>> {
  const response = await fetch(apiUrl("/api/v1/settings/skills"), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load skills");
  }
  return response.json();
}

export async function fetchRuntimeOverview(): Promise<RuntimeOverview> {
  const response = await fetch(apiUrl("/api/v1/runtime/overview"), { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Failed to load runtime overview");
  }
  return response.json();
}

export async function cancelJob(jobId: string): Promise<Job> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}/cancel`), { method: "POST" });
  if (!response.ok) {
    throw new Error(await apiErrorMessage(response, "Failed to cancel job"));
  }
  const payload = await response.json();
  return payload.job;
}

export async function deleteJob(jobId: string): Promise<void> {
  const response = await fetch(apiUrl(`/api/v1/jobs/${jobId}`), { method: "DELETE" });
  if (!response.ok) {
    throw new Error(await apiErrorMessage(response, "Failed to delete job"));
  }
}
