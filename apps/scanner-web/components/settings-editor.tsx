"use client";

import { fetchDocument, fetchRuntimeOverview, fetchSkills, updateDocument, updateExternalToolEnabled } from "@/lib/api";
import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { Bot, CheckCircle2, FileCog, FolderKanban, ShieldCheck, Wrench, XCircle } from "lucide-react";
import { parse, stringify } from "yaml";

import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import type { RuntimeOverview } from "@/lib/types";

type Kind = "scanner" | "mobsf" | "tools" | "platform";
type RuntimeToolItem = RuntimeOverview["tools"][number];
type ExternalRuntimeToolItem = NonNullable<RuntimeOverview["external_tools"]>[number];
type RuntimeToolLike = {
  name: string;
  lanes: string[];
  available: boolean;
  phases?: string[];
  resolved_path?: string | null;
  configured_path?: string | null;
  resolution?: string;
  description?: string;
  enabled?: boolean;
  config_document?: string | null;
  status_text?: string;
  errors?: string[];
  mode?: string | null;
  group_key?: string;
  group_label?: string;
  group_order?: number;
  group_summary?: string;
  purpose_summary?: string;
  capability_tags?: string[];
  multifunctional?: boolean;
};
type ToolGroupMeta = {
  key: string;
  label: string;
  order: number;
  summary: string;
};
type ToolGroupBucket<T extends RuntimeToolLike> = ToolGroupMeta & { items: T[] };

const SKILL_DESCRIPTIONS: Record<string, string> = {
  "analyze-apk-static": "Guía y criterios reutilizables para analizar APKs, extraer IOCs, secretos y vulnerabilidades Android.",
  "analyze-firmware-static": "Conocimiento operativo para firmware, extracción, ELF embebidos, llaves, endpoints y clasificación de equipos.",
  "maintain-scanner": "Convenciones del proyecto para mantener el core, contratos, resultados y estructura del escáner."
};

const AGENT_DESCRIPTIONS: Record<string, string> = {
  apk_static_specialist: "Subagente especializado en APK, reglas Android, secretos móviles, síntesis y triage de hallazgos de apps.",
  firmware_static_specialist: "Subagente especializado en firmware, extracción, análisis de texto/config y revisión de binarios embebidos.",
  scanner_maintainer: "Subagente enfocado en arquitectura, flujos cross-lane, persistencia y mantenimiento del escáner."
};
const FALLBACK_GROUP: ToolGroupMeta = {
  key: "uncategorized",
  label: "Sin clasificar",
  order: 9,
  summary: "Herramientas presentes en runtime sin clasificación específica todavía."
};
const TAG_LABEL_OVERRIDES: Record<string, string> = {
  apk: "APK",
  artifact_id: "artifact id",
  avb: "AVB",
  cves: "CVEs",
  dex_to_java: "DEX to Java",
  ioc_hunting: "IOC hunting",
  mqtt_validation: "MQTT validation",
  pki: "PKI",
  sbom: "SBOM",
  tls_validation: "TLS validation",
  urls: "URLs",
  vbmeta: "vbmeta"
};

type ObservableCleaningConfig = {
  exactDomains: string[];
  patterns: string[];
};

const EMPTY_OBSERVABLE_CLEANING_CONFIG: ObservableCleaningConfig = {
  exactDomains: [],
  patterns: [],
};

function byName<T extends { name: string }>(items: T[]): T[] {
  return [...items].sort((a, b) => a.name.localeCompare(b.name));
}

function formatCapabilityTag(tag: string) {
  const normalized = tag.trim().toLowerCase();
  if (TAG_LABEL_OVERRIDES[normalized]) return TAG_LABEL_OVERRIDES[normalized];
  return normalized.replaceAll("_", " ");
}

function describeToolPurpose(tool: RuntimeToolLike) {
  const purpose = String(tool.purpose_summary ?? "").trim();
  if (purpose) return purpose;
  const description = String(tool.description ?? "").trim();
  if (description) return description;
  return `Herramienta usada por los lanes: ${tool.lanes.join(", ")}.`;
}

function resolveGroupMeta(
  item: RuntimeToolLike,
  groupsByKey: Map<string, ToolGroupMeta>,
) {
  const key = String(item.group_key ?? "").trim() || FALLBACK_GROUP.key;
  return groupsByKey.get(key) ?? {
    key,
    label: String(item.group_label ?? FALLBACK_GROUP.label),
    order: Number(item.group_order ?? FALLBACK_GROUP.order),
    summary: String(item.group_summary ?? FALLBACK_GROUP.summary),
  };
}

function groupToolsByPurpose<T extends RuntimeToolLike>(
  items: T[],
  groups: RuntimeOverview["tool_groups"] | undefined,
): ToolGroupBucket<T>[] {
  const groupsByKey = new Map<string, ToolGroupMeta>(
    (groups ?? []).map((group) => [
      group.key,
      {
        key: group.key,
        label: group.label,
        order: group.order,
        summary: group.summary,
      },
    ]),
  );
  const buckets = new Map<string, ToolGroupBucket<T>>();
  for (const item of items) {
    const group = resolveGroupMeta(item, groupsByKey);
    const bucket = buckets.get(group.key) ?? { ...group, items: [] };
    bucket.items.push(item);
    buckets.set(group.key, bucket);
  }
  return [...buckets.values()]
    .map((bucket) => ({ ...bucket, items: byName(bucket.items) }))
    .sort((left, right) => left.order - right.order || left.label.localeCompare(right.label));
}

function ToolCapabilityTags({ tags }: { tags: string[] }) {
  if (!tags.length) return null;
  return (
    <div className="mt-3 flex flex-wrap gap-2">
      {tags.map((tag) => (
        <span
          className="rounded-full border border-white/10 bg-white/5 px-2 py-1 text-[11px] text-slate-200"
          key={tag}
        >
          {formatCapabilityTag(tag)}
        </span>
      ))}
    </div>
  );
}

function StandardToolCard({ tool }: { tool: RuntimeToolItem }) {
  return (
    <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-white">{tool.name}</span>
        <Badge tone={tool.available ? "completed" : "failed"}>{tool.available ? "up" : "down"}</Badge>
        {tool.multifunctional ? <Badge tone="warning">multifunción</Badge> : null}
      </div>
      <p className="mt-3 text-sm text-slate-300">{describeToolPurpose(tool)}</p>
      <ToolCapabilityTags tags={Array.isArray(tool.capability_tags) ? tool.capability_tags : []} />
      <p className="mt-3 text-xs text-slate-400">lanes: {tool.lanes.join(", ")}</p>
      {tool.phases?.length ? (
        <p className="mt-1 text-xs text-slate-400">fases firmware: {tool.phases.join(", ")}</p>
      ) : null}
      <p className="mt-1 text-xs text-slate-400">
        resolucion: <span className="font-mono text-slate-300">{tool.resolution ?? "missing"}</span>
      </p>
      {tool.configured_path ? (
        <p className="mt-1 break-all text-xs text-slate-500">config: {tool.configured_path}</p>
      ) : null}
      <p className="mt-1 break-all text-xs text-slate-500">{tool.resolved_path ?? "no encontrado"}</p>
    </div>
  );
}

function ExternalToolCard({
  tool,
  savingExternalTool,
  toggleExternalTool,
}: {
  tool: ExternalRuntimeToolItem;
  savingExternalTool: string | null;
  toggleExternalTool: (name: string, enabled: boolean) => Promise<void>;
}) {
  return (
    <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-white">{tool.name}</span>
            <Badge tone={tool.enabled ? "completed" : "queued"}>{tool.enabled ? "enabled" : "disabled"}</Badge>
            <Badge tone={tool.available ? "completed" : "failed"}>{tool.available ? "available" : "unavailable"}</Badge>
            {tool.multifunctional ? <Badge tone="warning">multifunción</Badge> : null}
          </div>
          <p className="text-sm text-slate-300">{describeToolPurpose(tool)}</p>
          <ToolCapabilityTags tags={Array.isArray(tool.capability_tags) ? tool.capability_tags : []} />
          <p className="text-xs text-slate-400">lanes: {tool.lanes.join(", ") || "n/a"}</p>
          {tool.config_document ? <p className="text-xs text-slate-500">config: {tool.config_document}</p> : null}
          {tool.mode ? <p className="text-xs text-slate-500">modo backend: {tool.mode}</p> : null}
          <p className="text-xs text-slate-400">{describeExternalStatus(tool)}</p>
        </div>
        <button
          aria-checked={tool.enabled}
          className={`relative mt-1 inline-flex h-7 w-14 shrink-0 rounded-full border transition ${
            tool.enabled ? "border-emerald-400/60 bg-emerald-400/30" : "border-white/15 bg-slate-900"
          } ${savingExternalTool === tool.name ? "opacity-60" : ""}`}
          disabled={savingExternalTool === tool.name}
          onClick={() => toggleExternalTool(tool.name, !tool.enabled)}
          role="switch"
          type="button"
        >
          <span
            className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow-sm transition ${
              tool.enabled ? "left-[1.85rem]" : "left-0.5"
            }`}
          />
        </button>
      </div>
    </div>
  );
}

function ToolGroupSection<T extends RuntimeToolLike>({
  group,
  renderItem,
}: {
  group: ToolGroupBucket<T>;
  renderItem: (item: T) => ReactNode;
}) {
  return (
    <section className="space-y-3" key={group.key}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-sm font-semibold text-white">{group.label}</p>
          <p className="mt-1 text-xs text-slate-400">{group.summary}</p>
        </div>
        <Badge tone="info">{group.items.length} tools</Badge>
      </div>
      <div className="grid gap-3 lg:grid-cols-2">
        {group.items.map((item) => (
          <div key={item.name}>{renderItem(item)}</div>
        ))}
      </div>
    </section>
  );
}

function describeExternalStatus(tool: NonNullable<RuntimeOverview["external_tools"]>[number]) {
  if (!tool.enabled) return "Desactivada globalmente.";
  if (tool.available) return tool.status_text;
  if (tool.errors?.length) return tool.errors.join(" · ");
  return tool.status_text;
}

function normalizeMultilineList(value: string) {
  const seen = new Set<string>();
  const items: string[] = [];
  for (const line of value.split("\n")) {
    const cleaned = line.trim();
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    items.push(cleaned);
  }
  return items;
}

function splitMultilineValue(value: string) {
  return value.split("\n");
}

function parseObservableCleaningConfig(content: string): ObservableCleaningConfig {
  const parsed = parse(content) as Record<string, unknown> | null;
  const intelligence = parsed && typeof parsed === "object" ? (parsed.intelligence as Record<string, unknown> | undefined) : undefined;
  const observableCleaning =
    intelligence && typeof intelligence === "object"
      ? (intelligence.observable_cleaning as Record<string, unknown> | undefined)
      : undefined;
  return {
    exactDomains: Array.isArray(observableCleaning?.ignore_exact_domains)
      ? observableCleaning?.ignore_exact_domains.map((item) => String(item).trim()).filter(Boolean)
      : [],
    patterns: Array.isArray(observableCleaning?.ignore_domain_patterns)
      ? observableCleaning?.ignore_domain_patterns.map((item) => String(item).trim()).filter(Boolean)
      : [],
  };
}

function applyObservableCleaningConfig(
  content: string,
  value: ObservableCleaningConfig,
) {
  const parsed = (parse(content) as Record<string, unknown> | null) ?? {};
  const nextDocument = typeof parsed === "object" && parsed ? { ...parsed } : {};
  const intelligence =
    nextDocument.intelligence && typeof nextDocument.intelligence === "object"
      ? { ...(nextDocument.intelligence as Record<string, unknown>) }
      : {};
  const observableCleaning =
    intelligence.observable_cleaning && typeof intelligence.observable_cleaning === "object"
      ? { ...(intelligence.observable_cleaning as Record<string, unknown>) }
      : {};

  observableCleaning.enabled = true;
  observableCleaning.apply_to_buckets = ["domains", "urls", "endpoints"];
  observableCleaning.ignore_exact_domains = value.exactDomains;
  observableCleaning.ignore_domain_patterns = value.patterns;
  intelligence.observable_cleaning = observableCleaning;
  nextDocument.intelligence = intelligence;
  return stringify(nextDocument);
}

export function SettingsEditor() {
  const [kind, setKind] = useState<Kind>("scanner");
  const [content, setContent] = useState("");
  const [platformContent, setPlatformContent] = useState("");
  const [skills, setSkills] = useState<Record<string, unknown> | null>(null);
  const [runtime, setRuntime] = useState<RuntimeOverview | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [savingExternalTool, setSavingExternalTool] = useState<string | null>(null);
  const [observableCleaning, setObservableCleaning] = useState<ObservableCleaningConfig>(EMPTY_OBSERVABLE_CLEANING_CONFIG);
  const [observableCleaningError, setObservableCleaningError] = useState<string | null>(null);

  async function refreshRuntime() {
    const [skillsPayload, runtimePayload] = await Promise.all([
      fetchSkills().catch(() => undefined),
      fetchRuntimeOverview().catch(() => undefined)
    ]);
    if (skillsPayload) setSkills(skillsPayload);
    if (runtimePayload) setRuntime(runtimePayload);
  }

  useEffect(() => {
    fetchDocument(kind).then((document) => setContent(document.content));
  }, [kind]);

  useEffect(() => {
    fetchDocument("platform").then((document) => setPlatformContent(document.content));
  }, []);

  useEffect(() => {
    try {
      setObservableCleaning(parseObservableCleaningConfig(platformContent));
      setObservableCleaningError(null);
    } catch (error) {
      setObservableCleaningError(error instanceof Error ? error.message : "No se pudo leer la configuración YAML.");
    }
  }, [platformContent]);

  useEffect(() => {
    refreshRuntime().catch(() => undefined);
  }, []);

  async function save() {
    const updated = await updateDocument(kind, content);
    setContent(updated.content);
    if (kind === "platform") {
      setPlatformContent(updated.content);
    }
    await refreshRuntime();
    setMessage(`Documento ${kind} guardado.`);
  }

  const skillItems = byName(
    (Array.isArray(skills?.items) ? (skills.items as Array<Record<string, unknown>>) : []).map((item) => ({
      name: String(item.name ?? ""),
      path: String(item.path ?? "")
    }))
  );
  const agentItems = byName(
    (Array.isArray(skills?.agents) ? (skills.agents as Array<Record<string, unknown>>) : []).map((item) => ({
      name: String(item.name ?? ""),
      path: String(item.path ?? "")
    }))
  );
  const toolItems = byName(runtime?.tools ?? []);
  const externalToolItems = byName(runtime?.external_tools ?? []);
  const toolGroups = groupToolsByPurpose(toolItems, runtime?.tool_groups);
  const externalToolGroups = groupToolsByPurpose(externalToolItems, runtime?.tool_groups);

  async function toggleExternalTool(name: string, enabled: boolean) {
    setSavingExternalTool(name);
    try {
      await updateExternalToolEnabled(name, enabled);
      await refreshRuntime();
      setMessage(`Herramienta externa ${name} ${enabled ? "activada" : "desactivada"}.`);
    } finally {
      setSavingExternalTool(null);
    }
  }

  async function saveObservableCleaning() {
    try {
      const nextContent = applyObservableCleaningConfig(platformContent, {
        exactDomains: normalizeMultilineList(observableCleaning.exactDomains.join("\n")),
        patterns: normalizeMultilineList(observableCleaning.patterns.join("\n")),
      });
      const updated = await updateDocument("platform", nextContent);
      setPlatformContent(updated.content);
      if (kind === "platform") {
        setContent(updated.content);
      }
      setObservableCleaning(parseObservableCleaningConfig(updated.content));
      setObservableCleaningError(null);
      await refreshRuntime();
      setMessage("Limpieza global de dominios basura guardada.");
    } catch (error) {
      setObservableCleaningError(error instanceof Error ? error.message : "No se pudo guardar la configuración de limpieza.");
    }
  }

  return (
    <div className="grid gap-6 xl:grid-cols-[280px_minmax(0,1fr)]">
      <div className="grid gap-4">
        <Card className="space-y-4">
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Settings</p>
          {(["scanner", "mobsf", "platform", "tools"] as Kind[]).map((entry) => (
            <button
              className={`rounded-xl px-3 py-2 text-left text-sm ${entry === kind ? "bg-amber-400 text-slate-950" : "bg-slate-950 text-slate-300"}`}
              key={entry}
              onClick={() => setKind(entry)}
              type="button"
            >
              {entry}
            </button>
          ))}
          <div className="border-t border-white/10 pt-4" id="runtime">
            <div className="flex items-center gap-2">
              <Bot className="h-4 w-4 text-amber-300" />
              <p className="text-xs uppercase tracking-[0.25em] text-emerald-300">Codex</p>
            </div>
            <div className="mt-3 rounded-xl border border-white/10 bg-slate-950/70 p-3 text-sm text-slate-300">
              <div className="flex items-center gap-2">
                <Badge tone={runtime?.codex.connected ? "completed" : "failed"}>{runtime?.codex.connected ? "connected" : "disconnected"}</Badge>
                <span className="truncate">{runtime?.codex.command ?? "codex"}</span>
              </div>
              <p className="mt-2 text-xs text-slate-400">{runtime?.codex.status_text ?? "Sin estado."}</p>
            </div>
          </div>
        </Card>

        <Card className="space-y-4" id="configs">
          <div className="flex items-center gap-2">
            <FileCog className="h-4 w-4 text-sky-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Configs</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Archivos de configuración global del escáner. Definen rutas, resultados, runtime de plataforma y parámetros de integración como MobSF.
          </p>
          <div className="mt-3 space-y-2 text-sm text-slate-300">
            {runtime?.configs.map((item) => (
              <div className="rounded-xl border border-white/10 bg-slate-950/70 p-3" key={item.name}>
                <div className="flex items-center justify-between gap-3">
                  <span>{item.name}</span>
                  {item.exists ? <CheckCircle2 className="h-4 w-4 text-emerald-300" /> : <XCircle className="h-4 w-4 text-rose-300" />}
                </div>
                <p className="mt-2 break-all text-xs text-slate-500">{item.path}</p>
              </div>
            ))}
          </div>
        </Card>
      </div>
      <div className="grid min-w-0 gap-4">
        <Card className="space-y-4" id="skills">
          <div className="flex items-center gap-2">
            <FolderKanban className="h-4 w-4 text-emerald-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-emerald-300">Skills</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Conocimiento reusable que Codex carga para analizar APKs, firmware y mantener el escáner con criterios consistentes.
          </p>
          <div className="mt-3 grid gap-3 text-sm text-slate-300">
            {skillItems.length ? skillItems.map((item) => (
              <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={item.name}>
                <p className="font-medium text-white">{item.name}</p>
                <p className="mt-2 text-sm text-slate-300">{SKILL_DESCRIPTIONS[item.name] ?? "Skill reutilizable cargada por Codex para ampliar criterios y flujos del escáner."}</p>
                <p className="mt-2 break-all text-xs text-slate-500">{item.path}</p>
              </div>
            )) : <p>Sin skills.</p>}
          </div>
        </Card>

        <Card className="space-y-4" id="agents">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-fuchsia-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-fuchsia-300">Agentes</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Subagentes especializados de Codex. Se usan para delegar tareas concretas por dominio, por ejemplo APK, firmware o mantenimiento del core.
          </p>
          <div className="mt-3 grid gap-3 text-sm text-slate-300">
            {agentItems.length ? agentItems.map((item) => (
              <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={item.name}>
                <p className="font-medium text-white">{item.name}</p>
                <p className="mt-2 text-sm text-slate-300">{AGENT_DESCRIPTIONS[item.name] ?? "Subagente especializado que ayuda a ejecutar tareas delimitadas dentro del escáner."}</p>
                <p className="mt-2 break-all text-xs text-slate-500">{item.path}</p>
              </div>
            )) : <p>Sin agentes.</p>}
          </div>
        </Card>

        <Card className="space-y-4" id="firmware-families">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-cyan-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-cyan-300">Familias Firmware</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Metodologías que el escáner puede activar según el tipo de firmware detectado. Esto le permite razonar distinto para OTAs Android, routers/ONT, paquetes de agentes o blobs genéricos.
          </p>
          <div className="mt-3 grid gap-3 text-sm text-slate-300">
            {runtime?.firmware?.sub_lanes?.length ? runtime.firmware.sub_lanes.map((item) => (
              <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={item.name}>
                <div className="flex items-center justify-between gap-3">
                  <p className="font-medium text-white">{item.name}</p>
                  <Badge tone={runtime.firmware?.families_enabled?.includes(item.name) ? "completed" : "failed"}>
                    {runtime.firmware?.families_enabled?.includes(item.name) ? "enabled" : "disabled"}
                  </Badge>
                </div>
                <p className="mt-2 text-sm text-slate-300">{item.description}</p>
                <p className="mt-2 text-xs text-slate-400">fases: {item.phases.join(", ")}</p>
              </div>
            )) : <p>Sin familias de firmware registradas.</p>}
            {runtime?.firmware ? (
              <p className="text-xs text-slate-500">
                validación activa de red: <span className="font-mono text-slate-300">{runtime.firmware.active_validation_policy}</span>
                <span className="ml-2 text-slate-600">no se ejecutan probes externos con curl/MQTT</span>
              </p>
            ) : null}
          </div>
        </Card>

        <Card className="space-y-4" id="tools">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-amber-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-amber-300">Herramientas</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Binarios y utilidades del sistema que el escáner necesita para ejecutar cada lane. Aquí se agrupan por propósito operativo para entender qué extrae, qué materializa, qué lee y qué busca.
          </p>
          <div className="mt-3 space-y-6 text-sm text-slate-300">
            {toolGroups.length ? toolGroups.map((group) => (
              <ToolGroupSection
                group={group}
                key={group.key}
                renderItem={(tool) => <StandardToolCard tool={tool} />}
              />
            )) : <p>Sin datos.</p>}
          </div>
        </Card>

        <Card className="space-y-4">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-cyan-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-cyan-300">Herramientas externas</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Integraciones opcionales que pueden depender de Docker, servicios externos o credenciales separadas. Se habilitan globalmente aquí para evitar ruido en los jobs cuando no están disponibles.
          </p>
          <div className="mt-3 space-y-6 text-sm text-slate-300">
            {externalToolGroups.length ? externalToolGroups.map((group) => (
              <ToolGroupSection
                group={group}
                key={group.key}
                renderItem={(tool) => (
                  <ExternalToolCard
                    savingExternalTool={savingExternalTool}
                    toggleExternalTool={toggleExternalTool}
                    tool={tool}
                  />
                )}
              />
            )) : <p>Sin herramientas externas registradas.</p>}
          </div>
        </Card>

        <Card className="space-y-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-300" />
            <p className="text-xs uppercase tracking-[0.25em] text-emerald-300">Limpieza de dominios</p>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Estas reglas generan `domains_cleaned.jsonl`, `urls_cleaned.jsonl` y `endpoints_cleaned.jsonl` en `raw/`.
            La IA revisa esos archivos filtrados, no el raw completo.
          </p>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="space-y-2">
              <p className="text-sm font-medium text-white">Dominios exactos a excluir</p>
              <textarea
                className="min-h-[220px] w-full rounded-2xl border border-white/10 bg-slate-950 p-4 font-mono text-sm text-slate-200 outline-none"
                onChange={(event) =>
                  setObservableCleaning((current) => ({
                    ...current,
                    exactDomains: splitMultilineValue(event.target.value),
                  }))
                }
                value={observableCleaning.exactDomains.join("\n")}
              />
              <p className="text-xs text-slate-500">
                Un dominio por línea. Se aplica a `domains`, y al host de `urls` y `endpoints`.
              </p>
            </div>
            <div className="space-y-2">
              <p className="text-sm font-medium text-white">Patrones de dominio a excluir</p>
              <textarea
                className="min-h-[220px] w-full rounded-2xl border border-white/10 bg-slate-950 p-4 font-mono text-sm text-slate-200 outline-none"
                onChange={(event) =>
                  setObservableCleaning((current) => ({
                    ...current,
                    patterns: splitMultilineValue(event.target.value),
                  }))
                }
                value={observableCleaning.patterns.join("\n")}
              />
              <p className="text-xs text-slate-500">
                Regex por línea. Evita patrones amplios como `.*googleapis.com` si no quieres esconder endpoints reales.
              </p>
            </div>
          </div>
          {observableCleaningError ? <p className="text-sm text-rose-300">{observableCleaningError}</p> : null}
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
            <span>Aplica a: domains, urls, endpoints</span>
            <span>Los archivos raw no se modifican</span>
          </div>
          <Button onClick={saveObservableCleaning} type="button">
            Guardar limpieza global
          </Button>
        </Card>

        <Card className="space-y-4">
          <div>
            <p className="text-xs uppercase tracking-[0.25em] text-amber-300">Editor global</p>
            <h1 className="mt-2 text-2xl font-semibold text-white">{kind}</h1>
          </div>
          <textarea
            className="min-h-[520px] w-full rounded-2xl border border-white/10 bg-slate-950 p-4 font-mono text-sm text-slate-200 outline-none"
            value={content}
            onChange={(event) => setContent(event.target.value)}
          />
          {message ? <p className="text-sm text-emerald-300">{message}</p> : null}
          <Button onClick={save} type="button">
            Guardar
          </Button>
        </Card>
      </div>
    </div>
  );
}
