"use client";

import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AppWindow, Boxes, Code2, ExternalLink, PackageSearch } from "lucide-react";

import { createFirmwareEmbeddedArtifactReview } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

type EmbeddedArtifactItem = {
  kind?: string;
  type_label?: string;
  name?: string;
  path?: string;
  relative_path?: string;
  location_hint?: string | null;
  size?: number;
  classification?: string | null;
  source_partition?: string | null;
  package_name?: string | null;
  summary?: string | null;
  auto_review_eligible?: boolean;
  auto_review_reason?: string | null;
  manual_review_available?: boolean;
  manual_review_reason?: string | null;
};

function formatBytes(value: number | undefined) {
  const size = Number(value ?? 0);
  if (!Number.isFinite(size) || size <= 0) return "0 B";
  if (size >= 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  if (size >= 1024) return `${Math.round(size / 1024)} KB`;
  return `${size} B`;
}

function artifactIcon(kind: string | undefined) {
  switch (kind) {
    case "apk":
      return AppWindow;
    case "elf":
      return Code2;
    case "apex":
      return Boxes;
    default:
      return PackageSearch;
  }
}

function artifactLabel(item: EmbeddedArtifactItem) {
  return String(item.type_label || item.kind || "Artefacto");
}

function artifactTone(kind: string | undefined) {
  switch (kind) {
    case "apk":
      return "border-emerald-400/20 bg-emerald-400/10 text-emerald-100";
    case "elf":
      return "border-cyan-400/20 bg-cyan-400/10 text-cyan-100";
    case "apex":
      return "border-amber-400/20 bg-amber-400/10 text-amber-100";
    default:
      return "border-white/10 bg-white/5 text-slate-100";
  }
}

function normalizeArtifactText(value: unknown) {
  return String(value ?? "").trim().toLowerCase().replaceAll("\\", "/");
}

function hasSeparatedMarker(value: string, marker: string) {
  if (!value || !marker) return false;
  return value === marker || value.includes(`.${marker}`) || value.includes(`-${marker}`) || value.includes(`_${marker}`);
}

function isLikelyEmbeddedNoise(item: EmbeddedArtifactItem) {
  const kind = normalizeArtifactText(item.kind);
  const name = normalizeArtifactText(item.name);
  const path = normalizeArtifactText(item.relative_path || item.path);
  const packageName = normalizeArtifactText(item.package_name);
  const classification = normalizeArtifactText(item.classification);
  const summary = normalizeArtifactText(item.summary);
  const packageOrName = `${packageName} ${name} ${summary}`;

  if (
    [
      "aosp_core",
      "google_base",
      "third_party_base",
      "resource_overlay",
      "demo_or_sample",
      "platform_vendor_base",
      "platform_library",
      "android_runtime_or_kernel_artifact",
    ].includes(classification)
  ) {
    return true;
  }

  if (kind === "apex") return true;

  if (kind === "apk") {
    if (path.includes("/overlay/")) return true;
    if (packageOrName.includes(".overlay") || packageOrName.includes(".resoverlay") || packageOrName.includes("_rro") || packageOrName.includes("-rro")) {
      return true;
    }
    if (hasSeparatedMarker(packageOrName, "demo") || hasSeparatedMarker(packageOrName, "sample")) return true;
    if (
      packageName === "com.droidlogic" ||
      packageName === "com.droidlogic.mictoggle" ||
      packageName === "com.droidlogic.tv.settings" ||
      packageName === "com.dolby.android.audio.service"
    ) {
      return true;
    }
  }

  if (kind === "elf") {
    if (/\.(ko|oat|odex|vdex|art)$/.test(path)) return true;
    if (
      path.includes("/system/framework/") ||
      path.includes("/system/lib/") ||
      path.includes("/system/lib64/") ||
      path.includes("/system_ext/lib/") ||
      path.includes("/system_ext/lib64/") ||
      path.includes("/vendor/lib/") ||
      path.includes("/vendor/lib64/") ||
      path.includes("/vendor_dlkm/") ||
      path.includes("/system_dlkm/")
    ) {
      return true;
    }
  }

  return false;
}

function isEffectiveAutoEligible(item: EmbeddedArtifactItem) {
  return Boolean(item.auto_review_eligible) && !isLikelyEmbeddedNoise(item);
}

function effectiveAutoReason(item: EmbeddedArtifactItem) {
  if (isLikelyEmbeddedNoise(item)) {
    return "Artefacto de sistema, overlay, demo o librería base omitido de la revisión prioritaria.";
  }
  return item.auto_review_reason ? String(item.auto_review_reason) : null;
}

export function EmbeddedArtifactCatalogPanel({
  jobId,
  jobProjectId,
  autoAnalyzeEmbeddedArtifacts,
  items,
}: {
  jobId: string;
  jobProjectId?: string | null;
  autoAnalyzeEmbeddedArtifacts?: boolean;
  items: EmbeddedArtifactItem[];
}) {
  const router = useRouter();
  const [busyPath, setBusyPath] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [enableIntelligence, setEnableIntelligence] = useState(false);

  const sortedItems = useMemo(() => {
    return [...items].sort((left, right) => {
      const leftAuto = isEffectiveAutoEligible(left) ? 0 : 1;
      const rightAuto = isEffectiveAutoEligible(right) ? 0 : 1;
      if (leftAuto !== rightAuto) return leftAuto - rightAuto;
      const leftKind = String(left.kind ?? "");
      const rightKind = String(right.kind ?? "");
      if (leftKind !== rightKind) return leftKind.localeCompare(rightKind);
      return String(left.name ?? left.relative_path ?? "").localeCompare(String(right.name ?? right.relative_path ?? ""));
    });
  }, [items]);

  const priorityItems = useMemo(() => sortedItems.filter((item) => !isLikelyEmbeddedNoise(item)), [sortedItems]);
  const secondaryItems = useMemo(() => sortedItems.filter((item) => isLikelyEmbeddedNoise(item)), [sortedItems]);
  const autoEligibleCount = priorityItems.filter((item) => isEffectiveAutoEligible(item)).length;
  const manualCount = priorityItems.filter((item) => item.manual_review_available !== false && Boolean(item.relative_path)).length;

  async function onReview(relativePath: string) {
    setBusyPath(relativePath);
    setError(null);
    try {
      const childJob = await createFirmwareEmbeddedArtifactReview(jobId, relativePath, { enableIntelligence });
      router.push(jobProjectId ? `/projects/${jobProjectId}` : `/jobs/${childJob.id}`);
      router.refresh();
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "No fue posible crear el job hijo.");
    } finally {
      setBusyPath(null);
    }
  }

  function renderArtifactCard(item: EmbeddedArtifactItem, secondary = false) {
    const relativePath = String(item.relative_path ?? "");
    const Icon = artifactIcon(item.kind);
    const likelyNoise = isLikelyEmbeddedNoise(item);
    const displayAuto = isEffectiveAutoEligible(item);
    const blockManual = likelyNoise && (String(item.kind ?? "").toLowerCase() === "elf" || String(item.kind ?? "").toLowerCase() === "apex");
    const launchable = item.manual_review_available !== false && Boolean(relativePath) && !blockManual;
    const manualReason =
      item.manual_review_reason ||
      (blockManual ? "Artefacto de sistema omitido por bajo valor de revisión individual." : null);
    const reason = effectiveAutoReason(item);

    return (
      <div
        className={`flex min-h-[240px] flex-col rounded-2xl border p-4 ${
          secondary ? "border-white/10 bg-slate-950/45" : "border-white/10 bg-slate-950/70"
        }`}
        key={`${String(item.kind ?? "artifact")}:${relativePath || String(item.path ?? item.name ?? "artifact")}`}
      >
        <div className="flex items-start justify-between gap-3">
          <span className={`inline-flex items-center gap-2 rounded-full border px-2 py-1 text-[10px] uppercase tracking-[0.18em] ${artifactTone(item.kind)}`}>
            <Icon className="h-3.5 w-3.5" />
            {artifactLabel(item)}
          </span>
          <Badge tone={displayAuto ? "completed" : "queued"}>{displayAuto ? "auto" : secondary ? "omitido" : "manual"}</Badge>
        </div>
        <div className="mt-4 space-y-2">
          <p className="line-clamp-2 break-words text-sm font-medium text-white">{String(item.name ?? "Artefacto embebido")}</p>
          {item.summary ? <p className="line-clamp-3 text-xs leading-5 text-slate-400">{String(item.summary)}</p> : null}
        </div>
        <div className="mt-4 space-y-2 text-xs text-slate-400">
          {item.location_hint ? <p><span className="text-slate-500">Ubicación:</span> {String(item.location_hint)}</p> : null}
          {item.source_partition ? <p><span className="text-slate-500">Partición:</span> {String(item.source_partition)}</p> : null}
          {item.classification ? <p><span className="text-slate-500">Tipo:</span> {String(item.classification)}</p> : null}
          <p><span className="text-slate-500">Tamaño:</span> {formatBytes(Number(item.size ?? 0))}</p>
        </div>
        <div className="mt-4 min-h-[52px] rounded-xl border border-white/10 bg-white/5 p-3">
          <p className="line-clamp-3 break-all text-[11px] text-slate-400">{relativePath || String(item.path ?? "")}</p>
        </div>
        {!displayAuto && reason ? <p className="mt-3 text-xs leading-5 text-amber-200">{reason}</p> : null}
        {item.path ? (
          <p className="mt-2 text-[11px] text-slate-500">
            <span className="inline-flex items-center gap-1">
              <ExternalLink className="h-3 w-3" />
              ruta persistida lista para job hijo
            </span>
          </p>
        ) : null}
        <div className="mt-auto pt-4">
          <Button
            className="w-full"
            disabled={!launchable || busyPath === relativePath}
            onClick={() => onReview(relativePath)}
            type="button"
          >
            {busyPath === relativePath ? "Creando job..." : "Lanzar revisión"}
          </Button>
          {!launchable && manualReason ? <p className="mt-2 text-xs text-slate-500">{String(manualReason)}</p> : null}
        </div>
      </div>
    );
  }

  return (
    <Card className="space-y-4">
      <div className="flex items-center gap-2">
        <PackageSearch className="h-4 w-4 text-emerald-300" />
        <h2 className="text-lg font-semibold text-white">Artefactos embebidos descubiertos</h2>
      </div>
      <p className="text-sm text-slate-400">
        Este catálogo muestra APKs, binarios ELF y empaquetados internos detectados dentro del firmware. Cada card permite lanzar una revisión individual del artefacto dentro del mismo proyecto.
      </p>
      <div className="grid gap-3 md:grid-cols-3">
        <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
          <p className="text-xs uppercase tracking-[0.18em] text-slate-300">artefactos</p>
          <p className="mt-2 text-2xl font-semibold text-white">{sortedItems.length}</p>
        </div>
        <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
          <p className="text-xs uppercase tracking-[0.18em] text-slate-300">priorizados</p>
          <p className="mt-2 text-2xl font-semibold text-white">{autoEligibleCount}</p>
        </div>
        <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4">
          <p className="text-xs uppercase tracking-[0.18em] text-slate-300">revisión manual</p>
          <p className="mt-2 text-2xl font-semibold text-white">{manualCount}</p>
        </div>
      </div>
      <p
        className={`rounded-xl border px-3 py-2 text-sm ${
          autoAnalyzeEmbeddedArtifacts
            ? "border-emerald-400/20 bg-emerald-400/10 text-emerald-100"
            : "border-amber-400/20 bg-amber-400/10 text-amber-100"
        }`}
      >
        {autoAnalyzeEmbeddedArtifacts
          ? "El autoanálisis de artefactos embebidos estaba activado en esta corrida. Los candidatos elegibles pudieron generar jobs hijo automáticamente."
          : "El autoanálisis de artefactos embebidos estaba desactivado en esta corrida. El catálogo sigue visible, pero las revisiones se lanzan solo de forma manual."}
      </p>
      <div className="rounded-2xl border border-amber-400/20 bg-amber-400/5 p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <label className="text-sm font-medium text-white" htmlFor="embedded-enable-intelligence">
              Filtro y revisión IA de observables
            </label>
            <p className="text-xs leading-5 text-slate-400">
              Actívalo solo para el artefacto embebido que vas a revisar. También habilita la síntesis Codex. Por defecto queda apagado.
            </p>
            <p className="text-xs leading-5 text-amber-200">Advertencia: puede consumir muchos tokens.</p>
          </div>
          <button
            aria-checked={enableIntelligence}
            className={`relative mt-1 inline-flex h-7 w-14 shrink-0 rounded-full border transition ${
              enableIntelligence ? "border-emerald-400/60 bg-emerald-400/30" : "border-white/15 bg-slate-900"
            }`}
            id="embedded-enable-intelligence"
            onClick={() => setEnableIntelligence((current) => !current)}
            role="switch"
            type="button"
          >
            <span
              className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow-sm transition ${
                enableIntelligence ? "left-[1.85rem]" : "left-0.5"
              }`}
            />
          </button>
        </div>
      </div>
      {error ? <p className="rounded-xl border border-rose-400/20 bg-rose-400/10 p-3 text-sm text-rose-200">{error}</p> : null}

      <div className="space-y-3">
        <div>
          <h3 className="text-sm font-semibold text-white">Artefactos priorizados para revisión</h3>
          <p className="mt-1 text-xs text-slate-400">
            Se muestran primero APKs y binarios no base que tienen mayor probabilidad de contener lógica propia, conectividad o configuración sensible.
          </p>
        </div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {priorityItems.map((item) => renderArtifactCard(item))}
        </div>
        {priorityItems.length === 0 ? (
          <p className="rounded-xl border border-white/10 bg-slate-950/70 p-3 text-sm text-slate-400">
            No hay artefactos priorizados con el criterio actual. Los artefactos de sistema quedan disponibles abajo para revisión manual cuando aplique.
          </p>
        ) : null}
      </div>

      {secondaryItems.length > 0 ? (
        <details className="rounded-2xl border border-white/10 bg-slate-950/50 p-4">
          <summary className="cursor-pointer text-sm font-semibold text-slate-200">
            Artefactos de sistema, overlays y librerías omitidas de prioridad ({secondaryItems.length})
          </summary>
          <p className="mt-3 text-xs leading-5 text-slate-400">
            Estos elementos suelen venir de Android, Google, overlays de recursos, demos o librerías base. Se conservan para trazabilidad, pero no se mezclan con los candidatos principales.
          </p>
          <div className="mt-4 grid gap-4 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
            {secondaryItems.map((item) => renderArtifactCard(item, true))}
          </div>
        </details>
      ) : null}

      {jobProjectId ? (
        <p className="text-xs text-slate-500">
          Los jobs hijo se crean dentro del mismo proyecto y conservan el enlace de origen hacia el firmware.
        </p>
      ) : null}
    </Card>
  );
}
