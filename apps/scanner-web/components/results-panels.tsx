import {
  BrainCircuit,
  Bug,
  Code2,
  ExternalLink,
  FileJson,
  Link2,
  ShieldAlert
} from "lucide-react";
import Link from "next/link";
import type { Route } from "next";

import { ArtifactExplorer } from "@/components/artifact-explorer";
import { EmbeddedArtifactCatalogPanel } from "@/components/embedded-artifact-catalog-panel";
import { Card } from "@/components/ui/card";
import { buildVscodeHref } from "@/lib/editor-paths";
import type { ArtifactItem, Job } from "@/lib/types";

type AnyRecord = Record<string, unknown>;

const INTELLIGENCE_BUCKETS = [
  { key: "domains", legacyKey: undefined, label: "Domains", countKey: "domains_count", legacyCountKey: undefined, icon: Link2 },
  { key: "urls", legacyKey: undefined, label: "URLs", countKey: "urls_count", legacyCountKey: undefined, icon: Link2 },
  { key: "endpoints", legacyKey: "api_endpoints", label: "Endpoints", countKey: "endpoints_count", legacyCountKey: "api_endpoints_count", icon: Link2 },
  { key: "ips", legacyKey: undefined, label: "IPs", countKey: "ips_count", legacyCountKey: undefined, icon: Link2 },
  { key: "secrets", legacyKey: undefined, label: "Secrets", countKey: "secrets_count", legacyCountKey: undefined, icon: ShieldAlert }
] as const;

export function ResultsPanels({
  analysis,
  artifacts,
  report,
  job
}: {
  analysis: Record<string, unknown>;
  artifacts: ArtifactItem[];
  report: Record<string, unknown>;
  job: Job;
}) {
  const identity = (analysis.identity ?? {}) as AnyRecord;
  const findingsReport = (analysis.findings_report ?? []) as AnyRecord[];
  const agentSummaryCard = (analysis.agent_summary_card ?? {}) as AnyRecord;
  const presentationFilters = (report.presentation_filters ?? analysis.presentation_filters ?? {}) as AnyRecord;
  const observableSummary = ((presentationFilters.enabled ? report.observable_summary ?? analysis.observable_summary : analysis.observable_summary ?? report.observable_summary) ?? {}) as AnyRecord;
  const prefilterSummary = (analysis.prefilter_summary ?? {}) as AnyRecord;
  const aiBudgetMetrics = (analysis.ai_budget_metrics ?? {}) as AnyRecord;
  const intelligenceSummary = (analysis.intelligence_summary ?? {}) as AnyRecord;
  const intelligenceReviews = (analysis.intelligence_reviews ?? {}) as Record<string, AnyRecord>;
  const windowsPackageAnalysis = (analysis.windows_package_analysis ?? report.windows_package_analysis ?? {}) as AnyRecord;
  const windowsPackageSummary = (windowsPackageAnalysis.summary ?? {}) as AnyRecord;
  const windowsPackageManifests = Array.isArray(windowsPackageAnalysis.manifests)
    ? (windowsPackageAnalysis.manifests as AnyRecord[])
    : [];
  const windowsPackagePeInventory = Array.isArray(windowsPackageAnalysis.pe_inventory)
    ? (windowsPackageAnalysis.pe_inventory as AnyRecord[])
    : [];
  const windowsPackageSignatures = Array.isArray(windowsPackageAnalysis.signatures)
    ? (windowsPackageAnalysis.signatures as AnyRecord[])
    : [];
  const embeddedArtifactCatalog = ((analysis.embedded_artifact_catalog ?? report.embedded_artifact_catalog ?? []) as AnyRecord[]).filter(Boolean);
  const findings = (report.findings ?? {}) as Record<string, AnyRecord[]>;
  const scan = (report.scan ?? {}) as AnyRecord;
  const summaryCoverage = (agentSummaryCard.coverage ?? {}) as AnyRecord;
  const summaryAnalyzed = Array.isArray(summaryCoverage.analyzed) ? (summaryCoverage.analyzed as string[]) : [];
  const summaryNotAnalyzed = Array.isArray(summaryCoverage.not_analyzed) ? (summaryCoverage.not_analyzed as string[]) : [];
  const summaryLimitations = Array.isArray(agentSummaryCard.limitations) ? (agentSummaryCard.limitations as string[]) : [];
  const rawObservablePaths = (((report.artifacts ?? {}) as AnyRecord).observable_raw_paths ?? {}) as Record<string, string>;
  const observableCleanedPaths = ((((report.artifacts ?? {}) as AnyRecord).observable_cleaned_paths ?? analysis.observable_cleaned_paths ?? {}) as Record<string, string>);
  const observableCleaningSummary = ((presentationFilters.enabled ? report.observable_cleaning_summary ?? analysis.observable_cleaning_summary : analysis.observable_cleaning_summary ?? report.observable_cleaning_summary) ?? {}) as AnyRecord;
  const prefilterBuckets = ((prefilterSummary.buckets ?? {}) as Record<string, AnyRecord>);
  const aiBudgetBuckets = ((aiBudgetMetrics.buckets ?? {}) as Record<string, AnyRecord>);
  const rawVulnerabilities = (findings.vulnerabilities ?? []) as AnyRecord[];
  const vulnerabilityFindings = dedupeVulnerabilityFindings(
    findingsReport.filter((item) => String(item.kind ?? "") === "vulnerability")
  );

  function findingKey(ruleId: string | undefined, path: string | undefined, line: number | undefined) {
    return `${ruleId ?? ""}|${path ?? ""}:${line ?? 1}`;
  }

  const vulnerabilityIndex = new Map<string, AnyRecord>();
  for (const vulnerability of rawVulnerabilities) {
    const evidence = Array.isArray(vulnerability.evidence)
      ? (vulnerability.evidence as AnyRecord[])
      : [];
    const primary = evidence[0] ?? {};
    vulnerabilityIndex.set(
      findingKey(String(vulnerability.rule_id ?? ""), String(primary.path ?? ""), Number(primary.line ?? 1)),
      vulnerability
    );
  }

  function isArchiveEvidencePath(path: string | undefined) {
    return /\.(aab|aar|apk|apex|bin|dex|elf|jar|jks|keystore|ko|p12|so|zip)$/i.test(String(path ?? ""));
  }

  function isMobsfBinaryEvidence(location: AnyRecord) {
    return String(location.surface ?? "") === "mobsf_report" && isArchiveEvidencePath(String(location.path ?? ""));
  }

  function codeFindingQuality(item: AnyRecord) {
    const locations = Array.isArray(item.locations) ? (item.locations as AnyRecord[]) : [];
    const primary = locations[0] ?? {};
    const path = String(primary.path ?? "");
    const line = Number(primary.line ?? 1);
    const severityScore = { high: 3, medium: 2, low: 1 }[String(item.severity ?? "").toLowerCase() as "high" | "medium" | "low"] ?? 0;
    let score = severityScore;
    if (path.toLowerCase().endsWith("androidmanifest.xml")) score += 40;
    else if (path && !isArchiveEvidencePath(path)) score += 20;
    if (line > 1) score += 2;
    if (isMobsfBinaryEvidence(primary)) score -= 20;
    return score;
  }

  function dedupeVulnerabilityFindings(items: AnyRecord[]) {
    const output: AnyRecord[] = [];
    const firstIndexByRule = new Map<string, number>();
    for (const item of items) {
      const key = String(item.rule_id ?? item.title ?? "");
      const existingIndex = firstIndexByRule.get(key);
      if (existingIndex === undefined) {
        firstIndexByRule.set(key, output.length);
        output.push(item);
        continue;
      }
      const existing = output[existingIndex];
      const existingLocations = Array.isArray(existing.locations) ? (existing.locations as AnyRecord[]) : [];
      const itemLocations = Array.isArray(item.locations) ? (item.locations as AnyRecord[]) : [];
      const hasBinaryDuplicate = existingLocations.some(isMobsfBinaryEvidence) || itemLocations.some(isMobsfBinaryEvidence);
      const hasManifestDuplicate = existingLocations.some((location) => String(location.path ?? "").toLowerCase().endsWith("androidmanifest.xml"))
        || itemLocations.some((location) => String(location.path ?? "").toLowerCase().endsWith("androidmanifest.xml"));
      if (hasBinaryDuplicate || hasManifestDuplicate) {
        if (codeFindingQuality(item) > codeFindingQuality(existing)) {
          output[existingIndex] = item;
        }
        continue;
      }
      output.push(item);
    }
    return output;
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
    if (normalizedPath.endsWith(".ts")) return "typescript";
    return "text";
  }

  function languageTone(language: string) {
    switch (language) {
      case "java":
        return {
          badge: "border-orange-400/20 bg-orange-400/10 text-orange-100",
          frame: "border-orange-400/15 bg-orange-950/20",
          line: "text-orange-200/50"
        };
      case "smali":
        return {
          badge: "border-fuchsia-400/20 bg-fuchsia-400/10 text-fuchsia-100",
          frame: "border-fuchsia-400/15 bg-fuchsia-950/20",
          line: "text-fuchsia-200/50"
        };
      case "xml":
      case "json":
        return {
          badge: "border-cyan-400/20 bg-cyan-400/10 text-cyan-100",
          frame: "border-cyan-400/15 bg-cyan-950/20",
          line: "text-cyan-200/50"
        };
      default:
        return {
          badge: "border-white/10 bg-white/5 text-slate-100",
          frame: "border-white/10 bg-slate-950/80",
          line: "text-slate-500"
        };
    }
  }

  function splitHighlighted(text: string, terms: string[]) {
    if (!terms.length) return [text];
    const escaped = terms
      .map((term) => term.trim())
      .filter(Boolean)
      .map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    if (!escaped.length) return [text];
    const pattern = new RegExp(`(${escaped.join("|")})`, "gi");
    const parts = text.split(pattern);
    return parts.filter(Boolean).map((part, index) =>
      terms.some((term) => term.toLowerCase() === part.toLowerCase()) ? (
        <mark className="rounded bg-amber-300/20 px-1 py-0.5 text-amber-100" key={`${part}-${index}`}>
          {part}
        </mark>
      ) : (
        part
      )
    );
  }

  function severityTone(value: string | undefined) {
    switch ((value ?? "").toLowerCase()) {
      case "high":
        return "border-rose-400/30 bg-rose-400/10 text-rose-200";
      case "medium":
        return "border-amber-400/30 bg-amber-400/10 text-amber-100";
      case "low":
        return "border-sky-400/30 bg-sky-400/10 text-sky-100";
      default:
        return "border-white/10 bg-white/5 text-slate-200";
    }
  }

  function scanStatusTone(value: string | undefined) {
    switch ((value ?? "").toLowerCase()) {
      case "success":
      case "completed":
        return "border-emerald-400/30 bg-emerald-400/10 text-emerald-100";
      case "partial_success":
        return "border-amber-400/30 bg-amber-400/10 text-amber-100";
      case "failed":
      case "error":
        return "border-rose-400/30 bg-rose-400/10 text-rose-100";
      default:
        return "border-white/10 bg-white/5 text-slate-200";
    }
  }

  function artifactScopeLabel(value: string | undefined) {
    switch (String(value ?? "")) {
      case "firmware_with_embedded_app_inventory":
        return "firmware + inventario APK";
      case "firmware_static_analysis":
        return "solo firmware";
      case "packaged_agent_analysis":
        return "paquete de agente";
      case "apk_deep_analysis":
        return "APK profunda";
      case "elf_binary_analysis":
        return "ELF/binario";
      case "binary_static_analysis":
        return "binario estático";
      case "windows_package_static_analysis":
        return "paquete Windows MSIX/AppX";
      default:
        return String(value ?? "análisis");
    }
  }

  function verdictTone(value: string | undefined) {
    switch (String(value ?? "")) {
      case "validated_semantically":
      case "likely_real":
        return "border-emerald-400/20 bg-emerald-400/10 text-emerald-100";
      case "context_dependent":
      case "inconclusive":
        return "border-amber-400/20 bg-amber-400/10 text-amber-100";
      case "public_or_non_secret":
      case "likely_noise":
        return "border-slate-400/20 bg-slate-400/10 text-slate-200";
      default:
        return "border-white/10 bg-white/5 text-slate-200";
    }
  }

  function relevanceTone(value: string | undefined) {
    switch (String(value ?? "")) {
      case "high":
        return "border-cyan-400/20 bg-cyan-400/10 text-cyan-100";
      case "medium":
        return "border-sky-400/20 bg-sky-400/10 text-sky-100";
      default:
        return "border-white/10 bg-white/5 text-slate-200";
    }
  }

  function sensitivityTone(value: string | undefined) {
    switch (String(value ?? "")) {
      case "high":
        return "border-rose-400/20 bg-rose-400/10 text-rose-100";
      case "medium":
      case "internal":
        return "border-amber-400/20 bg-amber-400/10 text-amber-100";
      case "public":
        return "border-slate-400/20 bg-slate-400/10 text-slate-200";
      default:
        return "border-white/10 bg-white/5 text-slate-200";
    }
  }

  function formatBytes(value: number) {
    if (!Number.isFinite(value) || value <= 0) return "0 B";
    if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
    if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${value} B`;
  }

  function renderLocations(locations: AnyRecord[], highlightTerms: string[], fallbackSurface?: string) {
    return (
      <div className="mt-3 space-y-3">
        {locations.map((location, locationIndex) => {
          const path = String(location.path ?? "");
          const line = Number(location.line ?? 1);
          const surface = String(location.surface ?? fallbackSurface ?? "text");
          const snippet = (location.snippet ?? undefined) as AnyRecord | undefined;
          const language = inferLanguage(path, surface);
          const tone = languageTone(language);
          const vscodeHref = buildVscodeHref(path, line);
          const hideBinarySnippet = isMobsfBinaryEvidence(location);
          return (
            <div className="rounded-xl border border-white/10 bg-slate-900/70 p-3" key={`${path}:${line}:${locationIndex}`}>
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] ${tone.badge}`}>
                  {language}
                </span>
                <p className="break-all text-xs text-slate-400">
                  {path}
                  {" : "}
                  {line}
                  {" "}
                  [{surface}]
                </p>
                {vscodeHref ? (
                  <a
                    className="inline-flex items-center gap-1 text-xs text-sky-300 underline decoration-sky-500/30 underline-offset-4 hover:text-sky-200"
                    href={vscodeHref}
                    rel="noreferrer"
                    target="_blank"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    abrir en VS Code
                  </a>
                ) : null}
              </div>
              {hideBinarySnippet ? (
                <p className="mt-3 rounded-xl border border-amber-400/20 bg-amber-400/10 px-3 py-2 text-xs leading-6 text-amber-100">
                  MobSF reportó este hallazgo sobre el APK empaquetado. Se omite el fragmento porque corresponde a contenido binario/ZIP, no a código fuente legible.
                </p>
              ) : snippet && String(snippet.text ?? "").trim() ? (
                <div className={`mt-3 overflow-auto rounded-xl border p-3 ${tone.frame}`}>
                  <div className="mb-2 flex items-center gap-2 text-[11px] uppercase tracking-[0.18em] text-slate-400">
                    <Code2 className="h-3.5 w-3.5" />
                    <span>fragmento detectado</span>
                  </div>
                  <pre className="min-w-0 whitespace-pre-wrap break-words text-xs text-slate-100">
                    {String(snippet.text ?? "")
                      .split("\n")
                      .map((snippetLine, snippetIndex) => {
                        const snippetLineNumber = Number(snippet.start_line ?? line) + snippetIndex;
                        const isFocusLine = snippetLineNumber === Number(snippet.focus_line ?? line);
                        return (
                          <div
                            className={`grid grid-cols-[3rem_1fr] gap-3 px-2 py-1 ${isFocusLine ? "rounded-lg bg-white/5 ring-1 ring-amber-300/20" : ""}`}
                            key={`${snippetLineNumber}-${snippetIndex}`}
                          >
                            <span className={`select-none text-right font-mono ${tone.line}`}>{snippetLineNumber}</span>
                            <span className="font-mono">{splitHighlighted(snippetLine, highlightTerms)}</span>
                          </div>
                        );
                      })}
                  </pre>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    );
  }

  function renderIntelligenceBucket(bucket: typeof INTELLIGENCE_BUCKETS[number]) {
    const review = intelligenceReviews[bucket.key] ?? (bucket.legacyKey ? intelligenceReviews[bucket.legacyKey] : undefined);
    if (!review) return null;
    const bucketPrefilter = prefilterBuckets[bucket.key] ?? (bucket.legacyKey ? prefilterBuckets[bucket.legacyKey] ?? {} : {});
    const bucketBudget = aiBudgetBuckets[bucket.key] ?? (bucket.legacyKey ? aiBudgetBuckets[bucket.legacyKey] ?? {} : {});
    const selected = Array.isArray(review.selected) ? (review.selected as AnyRecord[]) : [];
    const Icon = bucket.icon;
    return (
      <Card className="space-y-4" key={bucket.key}>
        <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs uppercase tracking-[0.25em] text-cyan-300">
              <Icon className="h-4 w-4" />
              <span>{bucket.label}</span>
            </div>
            <p className="mt-2 break-words text-sm leading-6 text-slate-300">
              {String(review.summary ?? "Sin revisión semántica adicional para este bucket.")}
            </p>
          </div>
          <div className="grid min-w-0 gap-2 text-sm text-slate-300">
            <p>Revisados: <span className="text-white">{String(review.reviewed_count ?? 0)}</span></p>
            <p>Priorizados: <span className="text-white">{String(review.selected_count ?? selected.length)}</span></p>
            <p>Descartados: <span className="text-white">{String(review.discarded_count ?? 0)}</span></p>
            <p>Omitidos por ruido: <span className="text-white">{String(bucketPrefilter.skipped_known_noise_count ?? 0)}</span></p>
            <p>Enviados a IA: <span className="text-white">{String(bucketPrefilter.sent_to_ai_count ?? 0)}</span></p>
            <p>Payload IA: <span className="text-white">{formatBytes(Number(bucketBudget.payload_bytes_total ?? 0))}</span></p>
          </div>
        </div>
        <p className="rounded-xl border border-cyan-400/15 bg-cyan-400/5 px-3 py-2 text-xs leading-6 text-cyan-100">
          Se aplicó prefiltrado determinista antes de IA. Esta card mezcla señal aceptada sin IA y candidatos ambiguos revisados semánticamente.
        </p>
        {selected.length ? (
          <div className="space-y-3">
            {selected.map((item, index) => {
              const value = String(item.value ?? item.normalized_value ?? "");
              const highlightTerms = [value, String(item.normalized_value ?? "")]
                .filter(Boolean)
                .filter((term) => term.length <= 160);
              const primaryLocation = item.primary_location && typeof item.primary_location === "object"
                ? [item.primary_location as AnyRecord]
                : [];
              const legacyLocations = Array.isArray(item.locations) ? (item.locations as AnyRecord[]) : [];
              const locations = primaryLocation.length ? primaryLocation : legacyLocations.slice(0, 1);
              const additionalLocationsCount = Number(
                item.additional_locations_count ?? (legacyLocations.length ? Math.max(legacyLocations.length - 1, 0) : 0)
              );
              const detectors = Array.isArray(item.tool_detectors) ? (item.tool_detectors as string[]) : [];
              const requestVariants = Array.isArray(item.request_variants) ? (item.request_variants as AnyRecord[]) : [];
              const contextStatus = String(item.context_status ?? "");
              const contextWarning = String(item.context_warning ?? "");
              return (
                <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={`${bucket.key}-${value}-${index}`}>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] ${verdictTone(String(item.verdict ?? ""))}`}>
                      {String(item.verdict ?? "unknown")}
                    </span>
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] ${relevanceTone(String(item.operational_relevance ?? ""))}`}>
                      relevancia {String(item.operational_relevance ?? "low")}
                    </span>
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] ${sensitivityTone(String(item.sensitivity ?? ""))}`}>
                      sensibilidad {String(item.sensitivity ?? "unknown")}
                    </span>
                    <span className="rounded-full border border-white/10 bg-white/5 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-slate-100">
                      {String(item.kind ?? "observable")}
                    </span>
                    <span className="rounded-full border border-white/10 bg-white/5 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-slate-100">
                      ocurrencias {String(item.occurrence_count ?? locations.length)}
                    </span>
                  </div>
                  <p className="mt-3 break-all text-sm font-medium text-white">{value}</p>
                  {item.reasoning_summary ? (
                    <p className="mt-2 break-words text-sm leading-6 text-slate-300">{String(item.reasoning_summary)}</p>
                  ) : null}
                  {item.recommended_follow_up ? (
                    <p className="mt-2 break-words text-xs text-slate-400">Siguiente paso: {String(item.recommended_follow_up)}</p>
                  ) : null}
                  {detectors.length ? (
                    <div className="mt-3 flex flex-wrap gap-2">
                      {detectors.map((detector, detectorIndex) => (
                        <span
                          className="rounded-full border border-slate-500/20 bg-slate-500/10 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-slate-200"
                          key={`${detector}-${detectorIndex}`}
                        >
                          {detector}
                        </span>
                      ))}
                    </div>
                  ) : null}
                  {bucket.key === "endpoints" && contextWarning ? (
                    <p className={`mt-3 rounded-xl border px-3 py-2 text-xs leading-6 ${contextStatus === "heavy_source_skipped" ? "border-rose-400/20 bg-rose-400/10 text-rose-100" : "border-amber-400/20 bg-amber-400/10 text-amber-100"}`}>
                      {contextWarning}
                    </p>
                  ) : null}
                  {bucket.key === "endpoints" && requestVariants.length ? (
                    <div className="mt-4 space-y-3">
                      {requestVariants.slice(0, 3).map((variant, variantIndex) => (
                        <div className="rounded-xl border border-cyan-400/15 bg-cyan-400/5 p-3" key={`${value}-variant-${variantIndex}`}>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded-full border border-cyan-400/20 bg-cyan-400/10 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-cyan-100">
                              {String(variant.protocol ?? "unknown")}
                            </span>
                            <span className="rounded-full border border-white/10 bg-white/5 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-slate-100">
                              {String(variant.confidence ?? "low")}
                            </span>
                            <span className="rounded-full border border-white/10 bg-white/5 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-slate-100">
                              {String(variant.completeness ?? "partial")}
                            </span>
                          </div>
                          {variant.request_text ? (
                            <pre className="mt-3 overflow-auto rounded-xl border border-white/10 bg-slate-950/80 p-3 text-xs text-slate-100">
                              {String(variant.request_text)}
                            </pre>
                          ) : null}
                          {Array.isArray(variant.evidence_refs) && variant.evidence_refs.length ? (
                            <p className="mt-2 text-xs text-slate-400">
                              Evidencia: {(variant.evidence_refs as string[]).filter(Boolean).join(" · ")}
                            </p>
                          ) : null}
                        </div>
                      ))}
                    </div>
                  ) : null}
                  {additionalLocationsCount > 0 ? (
                    <p className="mt-3 text-xs text-slate-400">
                      + {additionalLocationsCount} ubicaciones adicionales en el raw persistido.
                    </p>
                  ) : null}
                  {locations.length ? renderLocations(locations, highlightTerms, bucket.key) : null}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-sm text-slate-400">La revisión no priorizó observables adicionales en este bucket.</p>
        )}
      </Card>
    );
  }

  const intelligenceCards = INTELLIGENCE_BUCKETS.map(renderIntelligenceBucket).filter(Boolean);

  const rawObservableCards = INTELLIGENCE_BUCKETS.map((bucket) => {
    const rawPath = String(rawObservablePaths[bucket.key] ?? (bucket.legacyKey ? rawObservablePaths[bucket.legacyKey] ?? "" : "")).trim();
    const cleanPath = String(observableCleanedPaths[bucket.key] ?? (bucket.legacyKey ? observableCleanedPaths[bucket.legacyKey] ?? "" : "")).trim();
    if (!rawPath && !cleanPath) return null;
    const bucketPrefilter = prefilterBuckets[bucket.key] ?? (bucket.legacyKey ? prefilterBuckets[bucket.legacyKey] ?? {} : {});
    const bucketCleaning = ((((observableCleaningSummary.buckets ?? {}) as Record<string, AnyRecord>)[bucket.key] ?? (bucket.legacyKey ? ((observableCleaningSummary.buckets ?? {}) as Record<string, AnyRecord>)[bucket.legacyKey] ?? {} : {})) as AnyRecord);
    const summaryCount = Number(observableSummary[bucket.countKey] ?? (bucket.legacyCountKey ? observableSummary[bucket.legacyCountKey] ?? 0 : 0));
    const rawCount = Number(bucketCleaning.raw_count ?? bucketPrefilter.raw_count ?? summaryCount);
    const cleanedCount = presentationFilters.enabled && !["ips", "secrets"].includes(bucket.key)
      ? summaryCount
      : Number(bucketCleaning.cleaned_count ?? (summaryCount || rawCount));
    const review = intelligenceReviews[bucket.key] ?? (bucket.legacyKey ? intelligenceReviews[bucket.legacyKey] : undefined);
    const finalSelectedCount = Number(review?.selected_count ?? 0);
    const primaryCount = bucket.key === "ips" || bucket.key === "secrets"
      ? (finalSelectedCount > 0 ? finalSelectedCount : rawCount)
      : cleanedCount;
    const detailHref = `/results/${job.id}/observables/${bucket.key}` as Route;
    return (
      <Link
        className="group rounded-xl border border-white/10 bg-slate-950/70 p-5 transition hover:border-cyan-300/40 hover:bg-cyan-400/5"
        href={detailHref}
        key={bucket.key}
      >
        <div className="flex items-center gap-2 text-xs uppercase tracking-[0.22em] text-cyan-300">
          <FileJson className="h-4 w-4" />
          <span>{bucket.label}</span>
        </div>
        <p className="mt-4 text-5xl font-semibold tracking-tight text-white">{primaryCount}</p>
        <p className="mt-2 text-sm text-slate-400">
          {bucket.key === "ips" || bucket.key === "secrets" ? "indicadores priorizados" : "indicadores limpios"}
        </p>
        <p className="mt-4 inline-flex items-center gap-1 text-xs text-sky-300 group-hover:text-sky-100">
          Ver detalle
          <ExternalLink className="h-3.5 w-3.5" />
        </p>
      </Link>
    );
  }).filter(Boolean);

  return (
    <div className="grid min-w-0 gap-6">
      <Card className="grid gap-4">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
          <div className="min-w-0">
            <p className="text-xs uppercase tracking-[0.25em] text-amber-300">Resumen completo del análisis</p>
            <h1 className="break-words text-2xl font-semibold text-white">
              {String(agentSummaryCard.title ?? identity.label ?? job.artifact_name ?? "Artefacto")}
            </h1>
            <div className="mt-3 flex flex-wrap gap-2 text-[10px] uppercase tracking-[0.18em]">
              <span className={`rounded-full border px-2 py-1 ${scanStatusTone(String(agentSummaryCard.status ?? scan.status ?? job.status))}`}>
                {String(agentSummaryCard.status ?? scan.status ?? job.status)}
              </span>
              <span className="rounded-full border border-sky-400/20 bg-sky-400/10 px-2 py-1 text-sky-100">
                {artifactScopeLabel(String(agentSummaryCard.artifact_scope ?? ""))}
              </span>
              {agentSummaryCard.source ? (
                <span className="rounded-full border border-fuchsia-400/20 bg-fuchsia-400/10 px-2 py-1 text-fuchsia-100">
                  {String(agentSummaryCard.source)}
                </span>
              ) : null}
            </div>
            <p className="mt-4 whitespace-pre-wrap break-words text-sm leading-7 text-slate-200">
              {String(agentSummaryCard.narrative ?? identity.rationale ?? "Sin narrativa consolidada disponible.")}
            </p>
          </div>
          <div className="grid min-w-0 gap-2 text-sm text-slate-300">
            <p>Estado del escaneo: <span className="text-white">{String(scan.status ?? job.status)}</span></p>
            <p>Clasificación: <span className="text-white">{String(identity.classification ?? "unknown")}</span></p>
            <p>Confianza: <span className="text-white">{String(identity.confidence ?? "low")}</span></p>
            {agentSummaryCard.generated_at ? (
              <p>Generado: <span className="text-white">{String(agentSummaryCard.generated_at)}</span></p>
            ) : null}
          </div>
        </div>
        {(summaryAnalyzed.length || summaryNotAnalyzed.length || summaryLimitations.length) ? (
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
              <p className="text-xs uppercase tracking-[0.2em] text-emerald-300">Cobertura</p>
              <div className="mt-3 flex flex-wrap gap-2">
                {summaryAnalyzed.length ? summaryAnalyzed.slice(0, 6).map((item, index) => (
                  <span className="rounded-full border border-emerald-400/20 bg-emerald-400/10 px-2 py-1 text-xs text-emerald-100" key={index}>
                    {item}
                  </span>
                )) : <p className="text-sm text-slate-400">Sin detalle de cobertura.</p>}
              </div>
              {summaryCoverage.status_note ? (
                <p className="mt-3 break-words text-xs text-slate-400">{String(summaryCoverage.status_note)}</p>
              ) : null}
            </div>
            <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
              <p className="text-xs uppercase tracking-[0.2em] text-amber-300">Fuera o inconcluso</p>
              <div className="mt-3 space-y-2 text-sm text-slate-300">
                {summaryNotAnalyzed.length ? summaryNotAnalyzed.slice(0, 4).map((item, index) => (
                  <p className="break-words" key={index}>- {item}</p>
                )) : <p className="text-slate-400">Sin áreas excluidas explícitas.</p>}
              </div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
              <p className="text-xs uppercase tracking-[0.2em] text-rose-300">Limitaciones</p>
              <div className="mt-3 space-y-2 text-sm text-slate-300">
                {summaryLimitations.length ? summaryLimitations.slice(0, 4).map((item, index) => (
                  <p className="break-words" key={index}>- {item}</p>
                )) : <p className="text-slate-400">Sin limitaciones relevantes registradas.</p>}
              </div>
            </div>
          </div>
        ) : null}
      </Card>

      {Object.keys(windowsPackageAnalysis).length ? (
        <Card className="space-y-5">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
            <div>
              <div className="flex items-center gap-2 text-xs uppercase tracking-[0.25em] text-sky-300">
                <FileJson className="h-4 w-4" />
                <span>Paquete Windows</span>
              </div>
              <h2 className="mt-2 text-2xl font-semibold text-white">MSIX/AppX y binarios contenidos</h2>
              <p className="mt-2 text-sm leading-6 text-slate-400">
                Inventario determinista del manifiesto, capabilities, aplicaciones, firma y ejecutables PE del paquete.
              </p>
            </div>
            {windowsPackageAnalysis.analysis_path ? (
              <a
                className="inline-flex items-center gap-2 rounded-lg border border-sky-400/20 bg-sky-400/10 px-3 py-2 text-xs text-sky-100"
                href={buildVscodeHref(String(windowsPackageAnalysis.analysis_path), 1) ?? undefined}
              >
                Abrir análisis JSON
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            ) : null}
          </div>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            {[
              ["Manifiestos", windowsPackageSummary.manifest_count],
              ["Capabilities", windowsPackageSummary.capabilities_count],
              ["Aplicaciones", windowsPackageSummary.applications_count],
              ["Binarios PE", windowsPackageSummary.pe_count],
              ["PE profundos", windowsPackageSummary.pe_deep_analyzed_count]
            ].map(([label, value]) => (
              <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={String(label)}>
                <p className="text-xs uppercase tracking-[0.18em] text-slate-400">{String(label)}</p>
                <p className="mt-2 text-3xl font-semibold text-white">{String(value ?? 0)}</p>
              </div>
            ))}
          </div>
          {windowsPackageManifests.map((manifest, manifestIndex) => {
            const packageIdentity = (manifest.identity ?? {}) as AnyRecord;
            const capabilities = Array.isArray(manifest.capabilities) ? (manifest.capabilities as AnyRecord[]) : [];
            const applications = Array.isArray(manifest.applications) ? (manifest.applications as AnyRecord[]) : [];
            return (
              <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={`${String(manifest.member_name ?? "manifest")}-${manifestIndex}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-medium text-white">{String(packageIdentity.Name ?? manifest.member_name ?? "Manifest")}</p>
                  <span className="rounded-full border border-sky-400/20 bg-sky-400/10 px-2 py-0.5 text-[10px] uppercase tracking-[0.16em] text-sky-100">
                    {String(manifest.manifest_kind ?? "package")}
                  </span>
                  {manifest.full_trust_requested ? (
                    <span className="rounded-full border border-rose-400/30 bg-rose-400/10 px-2 py-0.5 text-[10px] uppercase tracking-[0.16em] text-rose-100">
                      full trust
                    </span>
                  ) : null}
                </div>
                <div className="mt-3 grid gap-2 text-sm text-slate-300 md:grid-cols-2">
                  <p>Publisher: <span className="break-all text-white">{String(packageIdentity.Publisher ?? "unknown")}</span></p>
                  <p>Versión: <span className="text-white">{String(packageIdentity.Version ?? "unknown")}</span></p>
                  <p>Arquitectura: <span className="text-white">{String(packageIdentity.ProcessorArchitecture ?? "unknown")}</span></p>
                  <p>Aplicaciones: <span className="text-white">{applications.length}</span></p>
                </div>
                {capabilities.length ? (
                  <div className="mt-4 flex flex-wrap gap-2">
                    {capabilities.slice(0, 24).map((capability, index) => (
                      <span
                        className={`rounded-full border px-2 py-1 text-xs ${capability.restricted ? "border-rose-400/25 bg-rose-400/10 text-rose-100" : "border-cyan-400/20 bg-cyan-400/10 text-cyan-100"}`}
                        key={`${String(capability.name ?? "capability")}-${index}`}
                      >
                        {String(capability.name ?? "unknown")}
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            );
          })}
          {windowsPackagePeInventory.length ? (
            <div>
              <p className="text-xs uppercase tracking-[0.2em] text-amber-300">Binarios PE</p>
              <div className="mt-3 grid gap-2 lg:grid-cols-2">
                {windowsPackagePeInventory.slice(0, 12).map((item, index) => (
                  <div className="rounded-lg border border-white/10 bg-black/30 p-3 text-sm" key={`${String(item.member_name ?? "pe")}-${index}`}>
                    <p className="break-all font-mono text-white">{String(item.member_name ?? "unknown")}</p>
                    <p className="mt-1 break-words text-xs text-slate-400">{String(item.file_description ?? "Sin descripción de formato")}</p>
                    <div className="mt-2 flex flex-wrap gap-2 text-[10px] uppercase tracking-[0.14em]">
                      <span className="rounded border border-white/10 px-2 py-1 text-slate-300">metadata {item.metadata_analyzed ? "sí" : "no"}</span>
                      <span className="rounded border border-white/10 px-2 py-1 text-slate-300">capa/floss {item.deep_analyzed ? "sí" : "no"}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
          {windowsPackageSignatures.length ? (
            <div className="rounded-xl border border-amber-400/20 bg-amber-400/5 p-4 text-sm text-amber-100">
              Firma presente. Se extrajo metadata PKCS#7 cuando fue compatible, pero no se validó criptográficamente toda la cadena ni el AppxBlockMap.
            </div>
          ) : null}
        </Card>
      ) : null}

      {intelligenceCards.length ? (
        <div className="grid gap-6">
          <Card className="grid gap-4">
            <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-xs uppercase tracking-[0.25em] text-cyan-300">
                  <BrainCircuit className="h-4 w-4" />
                  <span>Análisis con IA</span>
                </div>
                <h2 className="mt-2 text-2xl font-semibold text-white">Revisión semántica offline de observables</h2>
                <p className="mt-3 whitespace-pre-wrap break-words text-sm leading-7 text-slate-200">
                  {String(intelligenceSummary.summary_text ?? "Sin consolidación adicional de inteligencia para este artefacto.")}
                </p>
              </div>
              <div className="grid min-w-0 gap-2 text-sm text-slate-300">
                <p>Observables: <span className="text-white">{String(observableSummary.total_observables ?? 0)}</span></p>
                <p>Buckets revisados: <span className="text-white">{intelligenceCards.length}</span></p>
                <p>Enviados a IA: <span className="text-white">{String(Object.values(prefilterBuckets).reduce((total, item) => total + Number((item as AnyRecord).sent_to_ai_count ?? 0), 0))}</span></p>
                <p>Payload total: <span className="text-white">{formatBytes(Number(aiBudgetMetrics.payload_bytes_total ?? 0))}</span></p>
              </div>
            </div>
          </Card>
          {intelligenceCards}
        </div>
      ) : null}

      <Card className="space-y-4">
        <div className="flex items-center gap-2 text-xs uppercase tracking-[0.25em] text-rose-300">
          <Bug className="h-4 w-4" />
          <span>Análisis de código</span>
        </div>
        <h2 className="text-2xl font-semibold text-white">Configuraciones inseguras</h2>
        {vulnerabilityFindings.length ? (
          <div className="space-y-3">
            {vulnerabilityFindings.map((item, index) => {
              const locations = Array.isArray(item.locations) ? (item.locations as AnyRecord[]) : [];
              const primary = locations[0] ?? {};
              const rawVulnerability = vulnerabilityIndex.get(
                findingKey(String(item.rule_id ?? ""), String(primary.path ?? ""), Number(primary.line ?? 1))
              );
              const rawEvidence = Array.isArray(rawVulnerability?.evidence)
                ? (rawVulnerability?.evidence as AnyRecord[])
                : [];
              const owaspTags = Array.isArray(rawVulnerability?.owasp) ? (rawVulnerability?.owasp as string[]) : [];
              const masvsTags = Array.isArray(rawVulnerability?.masvs) ? (rawVulnerability?.masvs as string[]) : [];
              const renderedLocations = locations.map((location) => {
                const path = String(location.path ?? "");
                const line = Number(location.line ?? 1);
                const evidence = rawEvidence.find(
                  (entry) => String(entry.path ?? "") === path && Number(entry.line ?? 1) === line
                );
                return {
                  ...location,
                  snippet: (evidence?.snippet ?? location.snippet) as AnyRecord | undefined
                };
              });
              return (
                <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={`${String(item.rule_id ?? "vuln")}-${index}`}>
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="break-words font-medium text-white">{String(item.title ?? item.rule_id ?? "Vulnerability")}</p>
                    <span className={`rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] ${severityTone(String(item.severity ?? "medium"))}`}>
                      {String(item.severity ?? "medium")}
                    </span>
                    {owaspTags.map((tag, tagIndex) => (
                      <span className="rounded-full border border-cyan-400/20 bg-cyan-400/10 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-cyan-100" key={`${tag}-${tagIndex}`}>
                        {tag}
                      </span>
                    ))}
                    {masvsTags.map((tag, tagIndex) => (
                      <span className="rounded-full border border-violet-400/20 bg-violet-400/10 px-2 py-0.5 text-[10px] uppercase tracking-[0.18em] text-violet-100" key={`${tag}-${tagIndex}`}>
                        {tag}
                      </span>
                    ))}
                  </div>
                  <p className="mt-2 break-words text-slate-300">{String(item.summary ?? "")}</p>
                  {renderedLocations.length ? renderLocations(renderedLocations, [String(item.rule_id ?? ""), String(item.title ?? "")]) : null}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-sm text-slate-400">No se consolidaron configuraciones inseguras en código para esta corrida.</p>
        )}
      </Card>

      {rawObservableCards.length ? (
        <Card className="space-y-4">
          <div className="flex items-center gap-2 text-xs uppercase tracking-[0.25em] text-cyan-300">
            <FileJson className="h-4 w-4" />
            <span>Análisis de strings</span>
          </div>
          <h2 className="text-2xl font-semibold text-white">Análisis estático de strings e indicadores</h2>
          <p className="text-sm text-slate-400">
            Evidencia extraída por bucket desde strings, recursos y artefactos materializados para apoyar la revisión principal del scanner.
          </p>
          {presentationFilters.enabled ? (
            <p className="rounded-xl border border-cyan-400/15 bg-cyan-400/5 px-3 py-2 text-xs leading-6 text-cyan-100">
              Esta vista aplica dinámicamente la limpieza de dominios/rutas configurada actualmente. Los archivos raw y artefactos originales se conservan sin cambios.
            </p>
          ) : null}
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {rawObservableCards}
          </div>
        </Card>
      ) : null}

      {embeddedArtifactCatalog.length ? (
        <EmbeddedArtifactCatalogPanel
          autoAnalyzeEmbeddedArtifacts={job.auto_analyze_embedded_artifacts}
          items={embeddedArtifactCatalog}
          jobId={job.id}
          jobProjectId={job.project_id}
        />
      ) : null}

      <ArtifactExplorer artifacts={artifacts} jobId={job.id} />
    </div>
  );
}
