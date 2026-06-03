"use client";

import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AppWindow, Boxes, PackageSearch } from "lucide-react";

import { createFirmwareEmbeddedApkReview } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

type EmbeddedApkItem = {
  path?: string;
  relative_path?: string;
  name?: string;
  size?: number;
  package_name?: string | null;
  application_label?: string | null;
  source_partition?: string | null;
  classification?: string | null;
  excluded_from_review?: boolean;
  exclusion_reason?: string | null;
  reviewable?: boolean;
};

function formatBytes(value: number | undefined) {
  const size = Number(value ?? 0);
  if (!Number.isFinite(size) || size <= 0) return "0 B";
  if (size >= 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  if (size >= 1024) return `${Math.round(size / 1024)} KB`;
  return `${size} B`;
}

function classificationLabel(value: string | null | undefined) {
  switch (value) {
    case "aosp_core":
      return "AOSP core";
    case "google_base":
      return "Google base";
    case "custom_or_oem":
      return "OEM / operador";
    case "manual_review_disabled":
      return "Revisión deshabilitada";
    default:
      return value || "unknown";
  }
}

export function DiscoveredApksPanel({
  jobId,
  jobProjectId,
  items,
}: {
  jobId: string;
  jobProjectId?: string | null;
  items: EmbeddedApkItem[];
}) {
  const router = useRouter();
  const [busyPath, setBusyPath] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [enableIntelligence, setEnableIntelligence] = useState(false);

  const { reviewable, excluded } = useMemo(() => {
    const reviewableItems = items.filter((item) => item.reviewable);
    const excludedItems = items.filter((item) => item.excluded_from_review);
    return { reviewable: reviewableItems, excluded: excludedItems };
  }, [items]);

  async function onReview(relativePath: string) {
    setBusyPath(relativePath);
    setError(null);
    try {
      const childJob = await createFirmwareEmbeddedApkReview(jobId, relativePath, { enableIntelligence });
      router.push(jobProjectId ? `/projects/${jobProjectId}` : `/jobs/${childJob.id}`);
      router.refresh();
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "No fue posible crear el job hijo.");
    } finally {
      setBusyPath(null);
    }
  }

  return (
    <Card className="space-y-4">
      <div className="flex items-center gap-2">
        <PackageSearch className="h-4 w-4 text-emerald-300" />
        <h2 className="text-lg font-semibold text-white">APKs descubiertas</h2>
      </div>
      <p className="text-sm text-slate-400">
        El firmware solo inventaría APKs embebidas y extrae metadata básica. La revisión profunda de una APK se lanza manualmente como job hijo dentro del mismo proyecto.
      </p>
      <div className="rounded-2xl border border-amber-400/20 bg-amber-400/5 p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <label className="text-sm font-medium text-white" htmlFor="apk-enable-intelligence">
              Filtro y revisión IA de observables
            </label>
            <p className="text-xs leading-5 text-slate-400">
              Actívalo solo si quieres que la APK pase por prefiltro, revisión IA y síntesis Codex. Por defecto queda apagado.
            </p>
            <p className="text-xs leading-5 text-amber-200">Advertencia: puede consumir muchos tokens.</p>
          </div>
          <button
            aria-checked={enableIntelligence}
            className={`relative mt-1 inline-flex h-7 w-14 shrink-0 rounded-full border transition ${
              enableIntelligence ? "border-emerald-400/60 bg-emerald-400/30" : "border-white/15 bg-slate-900"
            }`}
            id="apk-enable-intelligence"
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
        <div className="flex items-center justify-between gap-3">
          <p className="text-sm font-medium text-white">APKs reviewables</p>
          <Badge tone="info">{reviewable.length}</Badge>
        </div>
        {reviewable.length ? (
          <div className="space-y-3">
            {reviewable.map((item) => {
              const relativePath = String(item.relative_path ?? "");
              const label = item.application_label || item.name || item.package_name || "APK";
              return (
                <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={relativePath || String(item.path ?? label)}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="break-words font-medium text-white">{String(label)}</p>
                        <Badge tone="completed">{classificationLabel(item.classification)}</Badge>
                        {item.source_partition ? <Badge tone="classified">{String(item.source_partition)}</Badge> : null}
                      </div>
                      <p className="break-all text-sm text-slate-300">{String(item.package_name || "package_desconocido")}</p>
                      <p className="break-all text-xs text-slate-500">{relativePath || String(item.path ?? "")}</p>
                      <p className="text-xs text-slate-400">{formatBytes(Number(item.size ?? 0))}</p>
                    </div>
                    <Button
                      className="shrink-0"
                      disabled={!relativePath || busyPath === relativePath}
                      onClick={() => onReview(relativePath)}
                      type="button"
                    >
                      {busyPath === relativePath ? "Creando job..." : "Revisar APK"}
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-sm text-slate-400">No hay APKs reviewables fuera del sistema base.</p>
        )}
      </div>

      {excluded.length ? (
        <details className="group rounded-2xl border border-white/10 bg-slate-950/50 p-4">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-sm font-medium text-white">
            <span className="inline-flex items-center gap-2">
              <Boxes className="h-4 w-4 text-slate-300" />
              Excluidas por sistema base
            </span>
            <Badge tone="queued">{excluded.length}</Badge>
          </summary>
          <div className="mt-4 space-y-3">
            {excluded.map((item) => {
              const label = item.application_label || item.name || item.package_name || "APK";
              return (
                <div className="rounded-xl border border-white/10 bg-slate-950/70 p-4" key={String(item.relative_path ?? item.path ?? label)}>
                  <div className="flex flex-wrap items-center gap-2">
                    <AppWindow className="h-4 w-4 text-slate-300" />
                    <p className="font-medium text-white">{String(label)}</p>
                    <Badge tone="queued">{classificationLabel(item.classification)}</Badge>
                  </div>
                  <p className="mt-2 break-all text-sm text-slate-300">{String(item.package_name || "package_desconocido")}</p>
                  <p className="mt-2 text-xs text-slate-400">{String(item.exclusion_reason || "Excluida por política de sistema base.")}</p>
                </div>
              );
            })}
          </div>
        </details>
      ) : null}

      {jobProjectId ? (
        <p className="text-xs text-slate-500">
          Los jobs hijo se crearán dentro del mismo proyecto y conservarán el enlace de origen hacia este firmware.
        </p>
      ) : null}
    </Card>
  );
}
