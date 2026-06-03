export type Job = {
  id: string;
  project_id?: string | null;
  project_name: string;
  project_description?: string | null;
  artifact_name: string;
  analysis_context?: string | null;
  artifact_type_hint?: string | null;
  auto_analyze_embedded_artifacts?: boolean;
  enable_external_tools?: boolean;
  enable_intelligence?: boolean;
  artifact_type?: string | null;
  status: string;
  phase: string;
  storage_path: string;
  results_path?: string | null;
  codex_session_id?: string | null;
  final_report_path?: string | null;
  final_analysis_path?: string | null;
  codex_summary?: string | null;
  error_message?: string | null;
  celery_task_id?: string | null;
  cancel_requested: boolean;
  created_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  retry_of_job_id?: string | null;
  source_job_id?: string | null;
  source_artifact_path?: string | null;
  source_artifact_kind?: string | null;
};

export type Project = {
  id: string;
  name: string;
  description: string;
  created_at?: string | null;
  updated_at?: string | null;
  job_count: number;
  last_job_at?: string | null;
  artifact_type_counts?: Record<string, number>;
};

export type ArtifactItem = {
  path: string;
  relative_path: string;
  size: number;
};

export type ArtifactContent = {
  path: string;
  relative_path: string;
  size: number;
  mime_type: string;
  is_text: boolean;
  truncated: boolean;
  content?: string | null;
};

export type ArtifactSearchItem = {
  path: string;
  relative_path: string;
  size: number;
  match_types: string[];
  content_line?: number | null;
  content_snippet?: string | null;
};

export type ObservableBucketKey = "domains" | "urls" | "endpoints" | "ips" | "secrets";

export type ObservableBucketView = "cleaned" | "raw" | "skipped" | "review" | "ai_selected" | "ai_discarded";

export type ObservableBucketItem = Record<string, unknown>;

export type ObservableBucketResponse = {
  bucket: ObservableBucketKey;
  view: ObservableBucketView;
  path?: string | null;
  relative_path?: string | null;
  total: number;
  limit: number;
  offset: number;
  items: ObservableBucketItem[];
};

export type JobEvent = {
  timestamp: string;
  job_id: string;
  kind: string;
  phase: string;
  title: string;
  message: string;
  tool?: string | null;
  severity: string;
  payload?: Record<string, unknown> | null;
  sequence: number;
};

export type DocumentPayload = {
  name?: string | null;
  path: string;
  kind: string;
  content: string;
};

export type RuntimeOverview = {
  codex: {
    connected: boolean;
    command: string;
    resolved_path?: string | null;
    resolution?: string;
    status_text: string;
  };
  configs: Array<{ name: string; path: string; exists: boolean }>;
  skills: Array<{ name: string; path: string }>;
  agents: Array<{ name: string; path: string }>;
  tool_groups?: Array<{
    key: string;
    label: string;
    order: number;
    summary: string;
  }>;
  tools: Array<{
    name: string;
    lanes: string[];
    phases?: string[];
    available: boolean;
    resolved_path?: string | null;
    configured_path?: string | null;
    resolution?: string;
    group_key?: string;
    group_label?: string;
    group_order?: number;
    group_summary?: string;
    purpose_summary?: string;
    capability_tags?: string[];
    multifunctional?: boolean;
  }>;
  external_tools?: Array<{
    name: string;
    enabled: boolean;
    available: boolean;
    lanes: string[];
    description: string;
    config_document?: string | null;
    status_text: string;
    errors?: string[];
    mode?: string | null;
    group_key?: string;
    group_label?: string;
    group_order?: number;
    group_summary?: string;
    purpose_summary?: string;
    capability_tags?: string[];
    multifunctional?: boolean;
  }>;
  firmware?: {
    families_enabled: string[];
    active_validation_policy: string;
    sub_lanes: Array<{
      name: string;
      description: string;
      phases: string[];
    }>;
  };
};
