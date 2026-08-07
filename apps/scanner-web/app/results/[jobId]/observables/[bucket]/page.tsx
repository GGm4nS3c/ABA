import Link from "next/link";
import type { Metadata, Route } from "next";
import { notFound } from "next/navigation";
import { ArrowLeft, Code2, ExternalLink, FileJson, KeyRound, ShieldAlert } from "lucide-react";

import { Card } from "@/components/ui/card";
import { fetchAnalysis, fetchJob, fetchObservableBucket, fetchReport } from "@/lib/api";
import { buildVscodeHref } from "@/lib/editor-paths";
import type { ObservableBucketKey, ObservableBucketResponse, ObservableBucketView } from "@/lib/types";

const PAGE_LIMIT = 100;

type AnyRecord = Record<string, unknown>;
type PageProps = {
  params: Promise<{ jobId: string; bucket: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
};

const BUCKETS: Record<ObservableBucketKey, { label: string; description: string }> = {
  domains: {
    label: "Domains",
    description: "Dominios y subdominios detectados en strings, recursos y artefactos materializados."
  },
  urls: {
    label: "URLs",
    description: "URLs completas y plantillas detectadas como indicadores de comunicación o referencia."
  },
  endpoints: {
    label: "Endpoints",
    description: "Puntos probables de comunicación cliente-servicio, incluyendo rutas HTTP, WebSocket y MQTT."
  },
  ips: {
    label: "IPs",
    description: "Direcciones IP encontradas y priorizadas según la evidencia persistida."
  },
  secrets: {
    label: "Secrets",
    description: "Secretos, API keys, certificados, keystores y material sensible o autenticable."
  }
};

function isBucket(value: string): value is ObservableBucketKey {
  return Object.prototype.hasOwnProperty.call(BUCKETS, value);
}

function firstQueryValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function offsetFor(searchParams: Record<string, string | string[] | undefined>, view: ObservableBucketView) {
  const raw = Number(firstQueryValue(searchParams[`${view}Offset`]) ?? 0);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0;
}

function emptyBucket(bucket: ObservableBucketKey, view: ObservableBucketView, offset = 0): ObservableBucketResponse {
  return { bucket, view, total: 0, limit: PAGE_LIMIT, offset, items: [], path: null, relative_path: null };
}

async function fetchBucketSafe(
  jobId: string,
  bucket: ObservableBucketKey,
  view: ObservableBucketView,
  offset: number
): Promise<ObservableBucketResponse> {
  try {
    return await fetchObservableBucket(jobId, bucket, view, PAGE_LIMIT, offset);
  } catch {
    return emptyBucket(bucket, view, offset);
  }
}

function lookupBucketRecord(payload: Record<string, unknown>, bucket: ObservableBucketKey): AnyRecord {
  const buckets = ((payload.buckets ?? {}) as Record<string, AnyRecord>) || {};
  return buckets[bucket] ?? (bucket === "endpoints" ? buckets.api_endpoints ?? {} : {});
}

function lookupReview(payload: Record<string, unknown>, bucket: ObservableBucketKey): AnyRecord {
  const reviews = ((payload.intelligence_reviews ?? {}) as Record<string, AnyRecord>) || {};
  return reviews[bucket] ?? (bucket === "endpoints" ? reviews.api_endpoints ?? {} : {});
}

function inferLanguage(path: string | undefined, surface: string | undefined) {
  const normalizedPath = String(path ?? "").toLowerCase();
  const normalizedSurface = String(surface ?? "").toLowerCase();
  if (normalizedSurface.includes("smali") || normalizedPath.endsWith(".smali")) return "smali";
  if (normalizedPath.endsWith(".java")) return "java";
  if (normalizedPath.endsWith(".kt")) return "kotlin";
  if (normalizedPath.endsWith(".xml")) return "xml";
  if (normalizedPath.endsWith(".json") || normalizedPath.endsWith(".jsonl")) return "json";
  if (normalizedPath.endsWith(".js")) return "javascript";
  if (normalizedPath.endsWith(".ts") || normalizedPath.endsWith(".tsx")) return "typescript";
  if (normalizedPath.endsWith(".pem") || normalizedPath.endsWith(".crt") || normalizedPath.endsWith(".cer")) return "pem";
  return "text";
}

function languageTone(language: string) {
  switch (language) {
    case "java":
    case "kotlin":
      return { badge: "border-orange-400/20 bg-orange-400/10 text-orange-100", frame: "border-orange-400/15 bg-orange-950/20", line: "text-orange-200/50" };
    case "smali":
      return { badge: "border-fuchsia-400/20 bg-fuchsia-400/10 text-fuchsia-100", frame: "border-fuchsia-400/15 bg-fuchsia-950/20", line: "text-fuchsia-200/50" };
    case "xml":
    case "json":
      return { badge: "border-cyan-400/20 bg-cyan-400/10 text-cyan-100", frame: "border-cyan-400/15 bg-cyan-950/20", line: "text-cyan-200/50" };
    case "pem":
      return { badge: "border-emerald-400/20 bg-emerald-400/10 text-emerald-100", frame: "border-emerald-400/15 bg-emerald-950/20", line: "text-emerald-200/50" };
    default:
      return { badge: "border-white/10 bg-white/5 text-slate-100", frame: "border-white/10 bg-slate-950/80", line: "text-slate-500" };
  }
}

function sanitizeSnippet(text: string) {
  return text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "·");
}

function splitHighlighted(text: string, terms: string[]) {
  const filteredTerms = terms
    .map((term) => term.trim())
    .filter((term) => term.length > 0 && term.length < 220);
  const escaped = filteredTerms.map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (!escaped.length) return text;
  const pattern = new RegExp(`(${escaped.join("|")})`, "gi");
  return text.split(pattern).filter(Boolean).map((part, index) =>
    filteredTerms.some((term) => term.toLowerCase() === part.toLowerCase()) ? (
      <mark className="rounded bg-amber-300/20 px-1 py-0.5 text-amber-100" key={`${part}-${index}`}>
        {part}
      </mark>
    ) : (
      part
    )
  );
}

function valueForItem(item: AnyRecord) {
  return String(item.normalized_value ?? item.value ?? item.raw_value ?? item.endpoint_value ?? "");
}

function locationForItem(item: AnyRecord) {
  const primary = item.primary_location && typeof item.primary_location === "object" ? (item.primary_location as AnyRecord) : {};
  const location = item.location && typeof item.location === "object" ? (item.location as AnyRecord) : {};
  const snippet = (primary.snippet ?? location.snippet ?? item.snippet) as AnyRecord | undefined;
  return {
    path: String(primary.path ?? location.path ?? item.source_path ?? ""),
    line: Number(primary.line ?? location.line ?? 1) || 1,
    surface: String(primary.surface ?? item.source_layer ?? "text"),
    snippet
  };
}

function isPkiFileEvidence(bucket: ObservableBucketKey, item: AnyRecord) {
  if (bucket !== "secrets") return false;
  const kind = String(item.kind ?? "").toLowerCase();
  const secretKind = String(item.secret_kind ?? "").toLowerCase();
  const sourceLayer = String(item.source_layer ?? "").toLowerCase();
  if (kind === "pem_private_key" || secretKind === "pem_private_key") return false;
  if (kind === "certificate" || kind === "keystore") return true;
  if (sourceLayer !== "filesystem_inventory") return false;
  return ["certificate", "x509_certificate", "pem_certificate", "public_ca", "integrity_certificate", "keystore", "private_key_material"].includes(secretKind);
}

function Badge({ children, tone = "slate" }: { children: React.ReactNode; tone?: "slate" | "cyan" | "emerald" | "amber" | "rose" }) {
  const tones = {
    slate: "border-white/10 bg-white/5 text-slate-200",
    cyan: "border-cyan-400/20 bg-cyan-400/10 text-cyan-100",
    emerald: "border-emerald-400/20 bg-emerald-400/10 text-emerald-100",
    amber: "border-amber-400/20 bg-amber-400/10 text-amber-100",
    rose: "border-rose-400/20 bg-rose-400/10 text-rose-100"
  };
  return <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] ${tones[tone]}`}>{children}</span>;
}

function SnippetBlock({ item, bucket }: { item: AnyRecord; bucket: ObservableBucketKey }) {
  const value = valueForItem(item);
  const location = locationForItem(item);
  const snippetText = String(location.snippet?.text ?? item.evidence_snippet ?? "").trim();
  const snippetWasTrimmed = Boolean(location.snippet?.truncated ?? item.evidence_snippet_truncated);
  const originalLength = Number(location.snippet?.original_length ?? item.evidence_snippet_original_length ?? 0);
  const vscodeHref = buildVscodeHref(location.path, location.line);
  const language = inferLanguage(location.path, location.surface);
  const tone = languageTone(language);
  return (
    <div className="mt-3 rounded-xl border border-white/10 bg-slate-900/70 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={bucket === "secrets" ? "amber" : "cyan"}>{String(item.kind ?? bucket)}</Badge>
        <Badge>{language}</Badge>
        <p className="break-all text-xs text-slate-400">
          {location.path || "ruta no disponible"}
          {location.path ? ` : ${location.line}` : ""}
          {" "}
          [{location.surface}]
        </p>
        {vscodeHref ? (
          <a className="inline-flex items-center gap-1 text-xs text-sky-300 underline decoration-sky-500/30 underline-offset-4 hover:text-sky-200" href={vscodeHref} rel="noreferrer" target="_blank">
            <ExternalLink className="h-3.5 w-3.5" />
            abrir en VS Code
          </a>
        ) : null}
      </div>
      {snippetText ? (
        <div className={`mt-3 overflow-auto rounded-xl border p-3 ${tone.frame}`}>
          <div className="mb-2 flex items-center gap-2 text-[11px] uppercase tracking-[0.18em] text-slate-400">
            <Code2 className="h-3.5 w-3.5" />
            <span>fragmento detectado</span>
            {snippetWasTrimmed ? (
              <span className="rounded-full border border-amber-300/20 bg-amber-300/10 px-2 py-0.5 text-[10px] text-amber-100">
                fragmento acotado{originalLength ? ` de ${originalLength.toLocaleString("es-CL")} caracteres` : ""}
              </span>
            ) : null}
          </div>
          <pre className="min-w-0 whitespace-pre-wrap break-words text-xs text-slate-100">
            {sanitizeSnippet(snippetText).split("\n").map((snippetLine, snippetIndex) => {
              const startLine = Number(location.snippet?.start_line ?? location.line);
              const snippetLineNumber = startLine + snippetIndex;
              const isFocusLine = snippetLineNumber === Number(location.snippet?.focus_line ?? location.line);
              return (
                <div className={`grid grid-cols-[3rem_1fr] gap-3 px-2 py-1 ${isFocusLine ? "rounded-lg bg-white/5 ring-1 ring-amber-300/20" : ""}`} key={`${snippetLineNumber}-${snippetIndex}`}>
                  <span className={`select-none text-right font-mono ${tone.line}`}>{snippetLineNumber}</span>
                  <span className="font-mono">{splitHighlighted(snippetLine, [value, String(item.raw_value ?? "")])}</span>
                </div>
              );
            })}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

function PkiEvidenceCard({ item }: { item: AnyRecord }) {
  const location = locationForItem(item);
  const value = valueForItem(item);
  const vscodeHref = buildVscodeHref(location.path, 1);
  const sensitivity = String(item.sensitivity ?? "unknown");
  return (
    <div className="rounded-xl border border-emerald-400/15 bg-emerald-400/5 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <KeyRound className="h-4 w-4 text-emerald-200" />
        <Badge tone="emerald">{String(item.kind ?? "pki")}</Badge>
        <Badge tone={sensitivity === "public" ? "slate" : "amber"}>{sensitivity}</Badge>
        {item.secret_kind ? <Badge>{String(item.secret_kind)}</Badge> : null}
      </div>
      <p className="mt-3 break-all text-sm font-medium text-white">{value || PathLabel(location.path)}</p>
      <p className="mt-2 break-all text-xs text-slate-400">{location.path}</p>
      <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-400">
        {item.tool_or_detector ? <span>detector: {String(item.tool_or_detector)}</span> : null}
        {item.confidence ? <span>confianza: {String(item.confidence)}</span> : null}
        {vscodeHref ? (
          <a className="inline-flex items-center gap-1 text-sky-300 underline decoration-sky-500/30 underline-offset-4 hover:text-sky-200" href={vscodeHref} rel="noreferrer" target="_blank">
            <ExternalLink className="h-3.5 w-3.5" />
            abrir archivo
          </a>
        ) : null}
      </div>
    </div>
  );
}

function PathLabel(path: string) {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

function IndicatorCard({ item, bucket }: { item: AnyRecord; bucket: ObservableBucketKey }) {
  if (isPkiFileEvidence(bucket, item)) return <PkiEvidenceCard item={item} />;
  const value = valueForItem(item);
  return (
    <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={bucket === "secrets" ? "amber" : "cyan"}>{String(item.kind ?? bucket)}</Badge>
        {item.confidence ? <Badge>{String(item.confidence)}</Badge> : null}
        {item.tool_or_detector ? <Badge>{String(item.tool_or_detector)}</Badge> : null}
        {item.source_layer ? <Badge>{String(item.source_layer)}</Badge> : null}
      </div>
      <p className="mt-3 break-all text-sm font-medium text-white">{value || "valor no disponible"}</p>
      {item.reasoning_summary ? <p className="mt-2 break-words text-sm leading-6 text-slate-300">{String(item.reasoning_summary)}</p> : null}
      {item.recommended_follow_up ? <p className="mt-2 break-words text-xs text-slate-400">Siguiente paso: {String(item.recommended_follow_up)}</p> : null}
      <SnippetBlock bucket={bucket} item={item} />
    </div>
  );
}

function PageControls({
  bucket,
  jobId,
  response,
  view
}: {
  bucket: ObservableBucketKey;
  jobId: string;
  response: ObservableBucketResponse;
  view: ObservableBucketView;
}) {
  const previousOffset = Math.max(response.offset - response.limit, 0);
  const nextOffset = response.offset + response.limit;
  const hasPrevious = response.offset > 0;
  const hasNext = nextOffset < response.total;
  const hrefFor = (offset: number): Route => `/results/${jobId}/observables/${bucket}?${view}Offset=${offset}` as Route;
  if (!hasPrevious && !hasNext) return null;
  return (
    <div className="mt-4 flex flex-wrap items-center gap-3 text-sm">
      {hasPrevious ? <Link className="text-sky-300 hover:text-sky-100" href={hrefFor(previousOffset)}>Anterior</Link> : null}
      <span className="text-slate-500">
        {response.offset + 1}-{Math.min(response.offset + response.items.length, response.total)} de {response.total}
      </span>
      {hasNext ? <Link className="text-sky-300 hover:text-sky-100" href={hrefFor(nextOffset)}>Siguiente</Link> : null}
    </div>
  );
}

function IndicatorSection({
  bucket,
  emptyCopy,
  jobId,
  response,
  title,
  view
}: {
  bucket: ObservableBucketKey;
  emptyCopy: string;
  jobId: string;
  response: ObservableBucketResponse;
  title: string;
  view: ObservableBucketView;
}) {
  return (
    <Card className="space-y-4">
      <div className="flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-cyan-300">{title}</p>
          <h2 className="mt-2 text-2xl font-semibold text-white">{response.total} registros</h2>
        </div>
        {response.relative_path ? <p className="break-all text-xs text-slate-500">{response.relative_path}</p> : null}
      </div>
      {response.items.length ? (
        <div className="space-y-3">
          {response.items.map((item, index) => (
            <IndicatorCard bucket={bucket} item={item} key={`${view}-${response.offset + index}-${valueForItem(item)}`} />
          ))}
        </div>
      ) : (
        <p className="text-sm text-slate-400">{emptyCopy}</p>
      )}
      <PageControls bucket={bucket} jobId={jobId} response={response} view={view} />
    </Card>
  );
}

function FileLinkCard({ label, response }: { label: string; response: ObservableBucketResponse }) {
  const vscodeHref = buildVscodeHref(response.path ?? undefined, 1);
  return (
    <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
      <p className="text-xs uppercase tracking-[0.22em] text-slate-300">{label}</p>
      <p className="mt-2 text-2xl font-semibold text-white">{response.total}</p>
      <p className="mt-2 break-all text-xs text-slate-400">{response.path ?? "archivo no disponible"}</p>
      {vscodeHref ? (
        <a className="mt-3 inline-flex items-center gap-1 text-xs text-sky-300 underline decoration-sky-500/30 underline-offset-4 hover:text-sky-200" href={vscodeHref} rel="noreferrer" target="_blank">
          <ExternalLink className="h-3.5 w-3.5" />
          abrir {label}
        </a>
      ) : null}
    </div>
  );
}

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { jobId, bucket } = await params;
  const label = isBucket(bucket) ? BUCKETS[bucket].label : bucket;
  try {
    const job = await fetchJob(jobId);
    return { title: `${label} - ${job.artifact_name}` };
  } catch {
    return { title: `${label} - observables` };
  }
}

export default async function ObservableBucketPage({ params, searchParams }: PageProps) {
  const { jobId, bucket: rawBucket } = await params;
  const resolvedSearchParams = await searchParams;
  if (!isBucket(rawBucket)) notFound();
  const bucket = rawBucket;
  const meta = BUCKETS[bucket];
  const offsets = {
    raw: offsetFor(resolvedSearchParams, "raw"),
    cleaned: offsetFor(resolvedSearchParams, "cleaned"),
    skipped: offsetFor(resolvedSearchParams, "skipped"),
    review: offsetFor(resolvedSearchParams, "review"),
    ai_selected: offsetFor(resolvedSearchParams, "ai_selected"),
    ai_discarded: offsetFor(resolvedSearchParams, "ai_discarded")
  };

  const [job, analysis, report, raw, cleaned, skipped, review, aiSelected, aiDiscarded] = await Promise.all([
    fetchJob(jobId),
    fetchAnalysis(jobId).catch((): Record<string, unknown> => ({})),
    fetchReport(jobId).catch((): Record<string, unknown> => ({})),
    fetchBucketSafe(jobId, bucket, "raw", offsets.raw),
    fetchBucketSafe(jobId, bucket, "cleaned", offsets.cleaned),
    fetchBucketSafe(jobId, bucket, "skipped", offsets.skipped),
    fetchBucketSafe(jobId, bucket, "review", offsets.review),
    fetchBucketSafe(jobId, bucket, "ai_selected", offsets.ai_selected),
    fetchBucketSafe(jobId, bucket, "ai_discarded", offsets.ai_discarded)
  ]);

  const observableCleaningSummary = (analysis.observable_cleaning_summary ?? report.observable_cleaning_summary ?? {}) as AnyRecord;
  const presentationFilters = (report.presentation_filters ?? analysis.presentation_filters ?? {}) as AnyRecord;
  const prefilterSummary = (analysis.prefilter_summary ?? report.prefilter_summary ?? {}) as AnyRecord;
  const aiBudgetMetrics = (analysis.ai_budget_metrics ?? report.ai_budget_metrics ?? {}) as AnyRecord;
  const cleaningBucket = lookupBucketRecord(observableCleaningSummary, bucket);
  const prefilterBucket = lookupBucketRecord(prefilterSummary, bucket);
  const budgetBucket = lookupBucketRecord(aiBudgetMetrics, bucket);
  const reviewBucket = lookupReview(analysis, bucket);
  const preferredMain = bucket === "domains" || bucket === "urls" || bucket === "endpoints"
    ? cleaned
    : (aiSelected.total > 0 ? aiSelected : raw);
  const usefulCount = bucket === "ips" || bucket === "secrets"
    ? (Number(reviewBucket.selected_count ?? aiSelected.total) || raw.total)
    : cleaned.total;
  const rawCount = Number(cleaningBucket.raw_count ?? prefilterBucket.raw_count ?? raw.total) || raw.total;
  const skippedCount = Number(prefilterBucket.skipped_known_noise_count ?? skipped.total) || skipped.total;
  const sentToAiCount = Number(prefilterBucket.sent_to_ai_count ?? review.total) || review.total;
  const payloadBytes = Number(budgetBucket.payload_bytes_total ?? 0);

  return (
    <div className="grid min-w-0 gap-6">
      <div className="flex flex-wrap items-center gap-3 text-sm text-slate-400">
        <Link className="inline-flex items-center gap-2 hover:text-white" href={`/results/${jobId}`}>
          <ArrowLeft className="h-4 w-4" />
          Volver a resultados
        </Link>
        <span className="text-slate-600">/</span>
        <span>{job.artifact_name}</span>
      </div>

      <header className="rounded-3xl border border-white/10 bg-slate-950/70 p-6">
        <div className="flex flex-wrap items-center gap-2 text-xs uppercase tracking-[0.25em] text-cyan-300">
          {bucket === "secrets" ? <ShieldAlert className="h-4 w-4" /> : <FileJson className="h-4 w-4" />}
          <span>Análisis estático de strings e indicadores</span>
        </div>
        <h1 className="mt-3 text-4xl font-semibold tracking-tight text-white">{meta.label}</h1>
        <p className="mt-3 max-w-4xl text-sm leading-6 text-slate-300">{meta.description}</p>
        {presentationFilters.enabled ? (
          <p className="mt-4 rounded-xl border border-cyan-400/15 bg-cyan-400/5 px-3 py-2 text-xs leading-6 text-cyan-100">
            La vista limpia/priorizada aplica los filtros configurados actualmente. La vista raw conserva la evidencia original sin filtrar.
          </p>
        ) : null}
      </header>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
        <Card>
          <p className="text-xs uppercase tracking-[0.2em] text-emerald-300">útiles</p>
          <p className="mt-2 text-4xl font-semibold text-white">{usefulCount}</p>
        </Card>
        <Card>
          <p className="text-xs uppercase tracking-[0.2em] text-slate-300">raw</p>
          <p className="mt-2 text-4xl font-semibold text-white">{rawCount}</p>
        </Card>
        <Card>
          <p className="text-xs uppercase tracking-[0.2em] text-slate-300">omitidos</p>
          <p className="mt-2 text-4xl font-semibold text-white">{skippedCount}</p>
        </Card>
        <Card>
          <p className="text-xs uppercase tracking-[0.2em] text-slate-300">enviados IA</p>
          <p className="mt-2 text-4xl font-semibold text-white">{sentToAiCount}</p>
          {payloadBytes ? <p className="mt-2 text-xs text-slate-500">{Math.round(payloadBytes / 1024)} KB payload</p> : null}
        </Card>
        <Card>
          <p className="text-xs uppercase tracking-[0.2em] text-slate-300">resultado IA</p>
          <p className="mt-2 text-4xl font-semibold text-white">{Number(reviewBucket.selected_count ?? aiSelected.total) || aiSelected.total}</p>
          <p className="mt-2 text-xs text-slate-500">{Number(reviewBucket.discarded_count ?? aiDiscarded.total) || aiDiscarded.total} descartados</p>
        </Card>
      </div>

      <Card className="space-y-4">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Archivos</p>
          <h2 className="mt-2 text-2xl font-semibold text-white">Evidencia persistida</h2>
        </div>
        <div className="grid gap-4 lg:grid-cols-2">
          <FileLinkCard label="raw" response={raw} />
          <FileLinkCard label={preferredMain.path === raw.path ? "principal" : "limpio"} response={preferredMain} />
        </div>
      </Card>

      <IndicatorSection
        bucket={bucket}
        emptyCopy="No hay indicadores principales para este bucket."
        jobId={jobId}
        response={preferredMain}
        title="Indicadores encontrados"
        view={preferredMain.view}
      />

      <div className="grid gap-6 xl:grid-cols-2">
        <IndicatorSection
          bucket={bucket}
          emptyCopy="No hay registros omitidos para este bucket."
          jobId={jobId}
          response={skipped}
          title="Omitidos por ruido conocido"
          view="skipped"
        />
        <IndicatorSection
          bucket={bucket}
          emptyCopy="No hay candidatos enviados a IA para este bucket."
          jobId={jobId}
          response={review}
          title="Enviados a IA"
          view="review"
        />
      </div>

      <div className="grid gap-6 xl:grid-cols-2">
        <IndicatorSection
          bucket={bucket}
          emptyCopy="La IA no priorizó indicadores en este bucket."
          jobId={jobId}
          response={aiSelected}
          title="Resultados IA priorizados"
          view="ai_selected"
        />
        <IndicatorSection
          bucket={bucket}
          emptyCopy="No hay descartes IA registrados para este bucket."
          jobId={jobId}
          response={aiDiscarded}
          title="Descartados por IA"
          view="ai_discarded"
        />
      </div>
    </div>
  );
}
