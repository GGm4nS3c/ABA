"use client";

import { apiUrl, cancelJob } from "@/lib/api";
import type { Job, JobEvent } from "@/lib/types";
import { CheckCircle2, CircleStop, Clock3, Layers3, LoaderCircle, Wrench, XCircle } from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";

import { DeleteJobButton } from "@/components/delete-job-button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";

const CANCELLABLE_STATUSES = new Set(["queued", "running", "cancelling"]);
const TERMINAL_STATUSES = new Set(["completed", "failed", "cancelled"]);
const MAX_TERMINAL_EVENTS = 1200;

const PROGRESS_STEPS = [
  { key: "queued", label: "En cola", aliases: ["queued"] },
  { key: "materializing", label: "Materializando artefacto", aliases: ["materializing", "materialization"] },
  { key: "classification", label: "Clasificacion", aliases: ["classified", "classification"] },
  { key: "analysis", label: "Analisis determinista", aliases: ["analysis"] },
  { key: "persisted", label: "Persistencia de resultados", aliases: ["persisted", "readable_persisted"] },
  { key: "observable_extraction", label: "Extraccion de observables", aliases: ["observable_extraction"] },
  { key: "observable_prefilter_domains", label: "Prefiltro domains", aliases: ["observable_prefilter_domains"] },
  { key: "observable_prefilter_urls", label: "Prefiltro URLs", aliases: ["observable_prefilter_urls"] },
  { key: "observable_prefilter_endpoints", label: "Prefiltro endpoints", aliases: ["observable_prefilter_endpoints"] },
  { key: "observable_prefilter_ips", label: "Prefiltro IPs", aliases: ["observable_prefilter_ips"] },
  { key: "observable_prefilter_secrets", label: "Prefiltro secrets", aliases: ["observable_prefilter_secrets"] },
  { key: "intelligence_review_domains", label: "IA domains", aliases: ["intelligence_review_domains", "intelligence_review_network"] },
  { key: "intelligence_review_urls", label: "IA URLs", aliases: ["intelligence_review_urls"] },
  { key: "intelligence_review_endpoints", label: "IA endpoints", aliases: ["intelligence_review_endpoints", "intelligence_review_api_endpoints"] },
  { key: "intelligence_review_ips", label: "IA IPs", aliases: ["intelligence_review_ips"] },
  { key: "intelligence_review_secrets", label: "IA secrets", aliases: ["intelligence_review_secrets", "intelligence_review_identity"] },
  { key: "intelligence_summary", label: "Resumen IA", aliases: ["intelligence_summary"] },
  { key: "codex_synthesis", label: "Sintesis Codex", aliases: ["codex_synthesis", "codex_summary_card"] },
  { key: "completed", label: "Finalizacion", aliases: ["completed"] }
];

function statusCopy(status: string) {
  const normalized = status.toLowerCase();
  if (normalized === "completed") return "Finalizado";
  if (normalized === "failed") return "Fallido";
  if (normalized === "running") return "En ejecución";
  if (normalized === "queued") return "En cola";
  if (normalized === "cancelling") return "Cancelando";
  if (normalized === "cancelled") return "Cancelado";
  return status;
}

function resolveProgressStepIndexForSteps(phase: string | null | undefined, steps: typeof PROGRESS_STEPS) {
  const normalized = String(phase ?? "").toLowerCase();
  if (!normalized) return -1;
  const exactIndex = steps.findIndex((step) => step.key === normalized || step.aliases.includes(normalized));
  if (exactIndex >= 0) return exactIndex;
  if (normalized.startsWith("observable_prefilter_")) {
    return steps.findIndex((step) => step.key === normalized);
  }
  if (normalized.startsWith("intelligence_review_")) {
    return steps.findIndex((step) => step.key === normalized);
  }
  if (normalized.includes("extract") || normalized.includes("jadx") || normalized.includes("apktool")) {
    return steps.findIndex((step) => step.key === "analysis");
  }
  if (normalized.includes("persist")) {
    return steps.findIndex((step) => step.key === "persisted");
  }
  if (normalized.includes("codex")) {
    return steps.findIndex((step) => step.key === "codex_synthesis");
  }
  return -1;
}

function latestKnownStepIndexForSteps(events: JobEvent[], steps: typeof PROGRESS_STEPS) {
  for (let index = events.length - 1; index >= 0; index -= 1) {
    const stepIndex = resolveProgressStepIndexForSteps(events[index]?.phase, steps);
    if (stepIndex >= 0) return stepIndex;
  }
  return -1;
}

function normalizeEventBuffer(items: JobEvent[]) {
  const bySequence = new Map<number, JobEvent>();
  for (const item of items) {
    if (item.sequence) {
      bySequence.set(item.sequence, item);
    }
  }
  return [...bySequence.values()].sort((left, right) => left.sequence - right.sequence).slice(-MAX_TERMINAL_EVENTS);
}

function payloadString(event: JobEvent, key: string): string | null {
  const value = event.payload?.[key];
  if (typeof value === "string" && value.trim()) return value;
  return null;
}

function payloadNumber(event: JobEvent, key: string): number {
  const value = event.payload?.[key];
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function formatLogTime(timestamp?: string | null) {
  if (!timestamp) return "--:--:--";
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "--:--:--";
  return date.toLocaleTimeString("es-CL", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function terminalStreamLabel(event: JobEvent) {
  if (event.kind === "tool.output_suppressed") return "limit";
  return payloadString(event, "stream") ?? event.kind;
}

function terminalMessage(event: JobEvent) {
  if (event.kind === "tool.output_suppressed") {
    const suppressed = payloadNumber(event, "suppressed_lines");
    return suppressed > 0 ? `${event.message} (${suppressed} lineas omitidas)` : event.message;
  }
  return payloadString(event, "line") ?? event.message;
}

function terminalLineClass(event: JobEvent) {
  const stream = terminalStreamLabel(event);
  const severity = event.severity?.toLowerCase();
  if (severity === "error") return "text-rose-300";
  if (stream === "stderr" || severity === "warning") return "text-amber-300";
  if (event.kind === "tool.output_suppressed") return "text-fuchsia-300";
  if (stream === "stdout") return "text-emerald-200";
  if (severity === "debug") return "text-slate-500";
  return "text-slate-200";
}

function TerminalLogPanel({ events }: { events: JobEvent[] }) {
  const terminalRef = useRef<HTMLDivElement | null>(null);
  const [isFollowing, setIsFollowing] = useState(true);
  const visibleEvents = useMemo(() => normalizeEventBuffer(events), [events]);
  const suppressedLines = useMemo(
    () => events.reduce((total, event) => total + (event.kind === "tool.output_suppressed" ? payloadNumber(event, "suppressed_lines") : 0), 0),
    [events]
  );
  const toolCount = useMemo(() => new Set(events.map((event) => event.tool).filter(Boolean)).size, [events]);

  useEffect(() => {
    if (!isFollowing) return;
    const node = terminalRef.current;
    if (!node) return;
    node.scrollTo({ top: node.scrollHeight, behavior: "smooth" });
  }, [isFollowing, visibleEvents.length]);

  function handleScroll() {
    const node = terminalRef.current;
    if (!node) return;
    const distanceFromBottom = node.scrollHeight - node.scrollTop - node.clientHeight;
    setIsFollowing(distanceFromBottom < 80);
  }

  function followLogs() {
    setIsFollowing(true);
    requestAnimationFrame(() => {
      const node = terminalRef.current;
      node?.scrollTo({ top: node.scrollHeight, behavior: "smooth" });
    });
  }

  return (
    <div className="overflow-hidden rounded-2xl border border-slate-800 bg-black shadow-2xl shadow-black/50">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-black px-4 py-3 font-mono text-xs text-slate-300">
        <div>
          <p className="text-emerald-300">terminal-job://tail-f</p>
          <p className="mt-1 text-slate-500">
            {events.length} eventos cargados · {visibleEvents.length} visibles · {toolCount} herramientas · {suppressedLines} lineas omitidas
          </p>
        </div>
        {!isFollowing ? (
          <button
            className="rounded-lg border border-emerald-400/40 bg-emerald-400/10 px-3 py-1.5 text-emerald-100 transition hover:bg-emerald-400/20"
            onClick={followLogs}
            type="button"
          >
            Seguir logs
          </button>
        ) : (
          <span className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-400">tail activo</span>
        )}
      </div>
      <div
        className="h-[75vh] overflow-auto bg-black px-4 py-3 font-mono text-[12px] leading-5 text-slate-200"
        onScroll={handleScroll}
        ref={terminalRef}
      >
        {visibleEvents.length ? (
          visibleEvents.map((event) => (
            <div className="grid gap-x-3 border-b border-slate-950/80 py-0.5 md:grid-cols-[72px_150px_120px_78px_minmax(0,1fr)]" key={event.sequence}>
              <span className="text-slate-600">{formatLogTime(event.timestamp)}</span>
              <span className="truncate text-cyan-300" title={event.phase}>
                {event.phase || "-"}
              </span>
              <span className="truncate text-violet-300" title={event.tool ?? event.title}>
                {event.tool ?? "job"}
              </span>
              <span className="truncate text-slate-500">{terminalStreamLabel(event)}</span>
              <span className={`whitespace-pre-wrap break-words ${terminalLineClass(event)}`}>{terminalMessage(event)}</span>
            </div>
          ))
        ) : (
          <p className="text-slate-500">Esperando eventos del job...</p>
        )}
      </div>
    </div>
  );
}

export function JobLiveView({ job, initialEvents }: { job: Job; initialEvents: JobEvent[] }) {
  const [events, setEvents] = useState<JobEvent[]>(() => normalizeEventBuffer(initialEvents));
  const [currentJob, setCurrentJob] = useState<Job>(job);
  const [isCancelling, setIsCancelling] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);

  useEffect(() => {
    const socket = new WebSocket(apiUrl(`/api/v1/jobs/${job.id}/events`).replace(/^http/, "ws"));
    socket.onmessage = (message) => {
      const payload = JSON.parse(message.data) as JobEvent;
      if (!payload.sequence) {
        return;
      }
      setEvents((current) => {
        if (current.some((item) => item.sequence === payload.sequence)) {
          return current;
        }
        return normalizeEventBuffer([...current, payload]);
      });
    };
    return () => socket.close();
  }, [job.id]);

  useEffect(() => {
    let cancelled = false;
    async function poll() {
      try {
        const response = await fetch(apiUrl(`/api/v1/jobs/${job.id}`), { cache: "no-store" });
        if (!response.ok) {
          return;
        }
        const payload = (await response.json()) as Job;
        if (!cancelled) {
          setCurrentJob(payload);
        }
      } catch {
        return;
      }
    }
    void poll();
    const interval = window.setInterval(poll, 2500);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [job.id]);

  const orderedEvents = useMemo(() => normalizeEventBuffer(events), [events]);
  const lastEvent = orderedEvents.at(-1);
  const progressSteps = useMemo(
    () =>
      currentJob.enable_intelligence
        ? PROGRESS_STEPS
        : PROGRESS_STEPS.filter(
            (step) =>
              !step.key.startsWith("observable_prefilter_") &&
              !step.key.startsWith("intelligence_review_") &&
              step.key !== "intelligence_summary" &&
              step.key !== "codex_synthesis"
          ),
    [currentJob.enable_intelligence]
  );
  const progressState = useMemo(() => {
    const status = currentJob.status.toLowerCase();
    const phaseStepIndex = resolveProgressStepIndexForSteps(currentJob.phase, progressSteps);
    const eventStepIndex = latestKnownStepIndexForSteps(events, progressSteps);
    const activeStepIndex = Math.max(phaseStepIndex, eventStepIndex, status === "queued" ? 0 : -1);
    const isCompleted = status === "completed";
    const isTerminal = TERMINAL_STATUSES.has(status);
    const percent = isCompleted
      ? 100
      : activeStepIndex >= 0
        ? Math.min(99, Math.max(5, Math.round(((activeStepIndex + 1) / progressSteps.length) * 100)))
        : 0;
    const remainingSteps = isTerminal ? 0 : Math.max(0, progressSteps.length - activeStepIndex - 1);
    const remainingLabel = isCompleted
      ? "Completado"
      : status === "failed"
        ? "Detenido por error"
        : status === "cancelled"
          ? "Cancelado"
          : `${remainingSteps} etapas estimadas restantes`;
    return {
      activeStepIndex,
      currentStepLabel: activeStepIndex >= 0 ? progressSteps[activeStepIndex]?.label : "Esperando inicio",
      isTerminal,
      percent,
      remainingLabel,
      remainingSteps,
    };
  }, [currentJob.phase, currentJob.status, events, progressSteps]);
  const canCancel = CANCELLABLE_STATUSES.has(currentJob.status.toLowerCase());

  async function handleCancelJob() {
    if (!window.confirm("¿Confirmas cancelar toda la operacion? Se detendra el job y se revocara la tarea en ejecucion.")) {
      return;
    }
    setIsCancelling(true);
    setCancelError(null);
    try {
      const updated = await cancelJob(currentJob.id);
      setCurrentJob(updated);
    } catch (error) {
      setCancelError(error instanceof Error ? error.message : "No se pudo cancelar el job.");
    } finally {
      setIsCancelling(false);
    }
  }

  return (
    <div className="grid gap-6 xl:grid-cols-[360px_minmax(0,1fr)]">
      <Card className="space-y-4">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Job</p>
          <h1 className="mt-2 text-2xl font-semibold text-white">{currentJob.artifact_name}</h1>
        </div>
        <div className="grid gap-3 text-sm text-slate-300">
          <div className="flex items-center justify-between">
            <span>Proyecto</span>
            {currentJob.project_id ? (
              <Link className="max-w-[12rem] truncate text-right text-sky-200 hover:text-white" href={`/projects/${currentJob.project_id}`}>
                {currentJob.project_name}
              </Link>
            ) : (
              <span>{currentJob.project_name}</span>
            )}
          </div>
          <div className="flex items-center justify-between">
            <span>Estado</span>
            <Badge tone={currentJob.status}>{statusCopy(currentJob.status)}</Badge>
          </div>
          <div className="flex items-center justify-between">
            <span>Fase</span>
            <Badge tone={currentJob.phase}>{currentJob.phase}</Badge>
          </div>
          <div className="flex items-center justify-between">
            <span>Tipo</span>
            <span>{currentJob.artifact_type ?? currentJob.artifact_type_hint ?? "pending"}</span>
          </div>
          {currentJob.analysis_context ? (
            <div className="grid gap-1">
              <span>Contexto</span>
              <p className="rounded-xl border border-white/10 bg-slate-950/70 px-3 py-2 text-xs leading-5 text-slate-300">
                {currentJob.analysis_context}
              </p>
            </div>
          ) : null}
          <div className="flex items-center justify-between">
            <span>Autoanálisis embebido</span>
            <Badge tone={currentJob.auto_analyze_embedded_artifacts ? "completed" : "queued"}>
              {currentJob.auto_analyze_embedded_artifacts ? "Activado" : "Desactivado"}
            </Badge>
          </div>
          <div className="flex items-center justify-between">
            <span>Herramientas externas</span>
            <Badge tone={currentJob.enable_external_tools ? "completed" : "queued"}>
              {currentJob.enable_external_tools ? "Activadas" : "Desactivadas"}
            </Badge>
          </div>
          <div className="flex items-center justify-between">
            <span>IA observables/Codex</span>
            <Badge tone={currentJob.enable_intelligence ? "completed" : "queued"}>
              {currentJob.enable_intelligence ? "Activado" : "Desactivado"}
            </Badge>
          </div>
          <div className="flex items-center justify-between">
            <span>Creado</span>
            <span className="text-right text-slate-400">{currentJob.created_at ?? "n/a"}</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Codex session</span>
            <span className="max-w-[12rem] truncate text-right text-slate-400">{currentJob.codex_session_id ?? "pendiente"}</span>
          </div>
        </div>
        <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
          <div className="flex items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-sm text-white">
                <Layers3 className="h-4 w-4 text-amber-300" />
                <span>Progreso del job</span>
              </div>
              <p className="mt-2 text-xs text-slate-400">{progressState.currentStepLabel}</p>
            </div>
            <div className="text-right">
              <p className="text-3xl font-semibold text-white">{progressState.percent}%</p>
              <p className="mt-1 text-xs text-slate-400">{progressState.remainingLabel}</p>
            </div>
          </div>
          <div className="mt-4 h-3 overflow-hidden rounded-full bg-slate-900">
            <div className="h-full rounded-full bg-gradient-to-r from-sky-400 via-fuchsia-400 to-emerald-400 transition-all" style={{ width: `${progressState.percent}%` }} />
          </div>
          <div className="mt-3 rounded-xl border border-white/10 bg-slate-900/80 p-3 text-xs text-slate-300">
            <div className="flex items-center justify-between gap-3">
              <span className="text-slate-400">Ultima actividad</span>
              <span className="text-right text-white">{lastEvent?.title ?? "Esperando eventos"}</span>
            </div>
            <p className="mt-2 text-slate-400">
              {TERMINAL_STATUSES.has(currentJob.status.toLowerCase()) ? "No quedan etapas activas." : `Faltan ${progressState.remainingSteps} etapas estimadas para terminar.`}
            </p>
          </div>
          <div className="mt-4 grid gap-2">
            {progressSteps.map((step, index) => (
              <div className="flex items-center gap-3" key={step.key}>
                <div
                  className={`h-2.5 w-2.5 rounded-full ${
                    currentJob.status === "completed" || index < progressState.activeStepIndex
                      ? "bg-emerald-300"
                      : index === progressState.activeStepIndex && !progressState.isTerminal
                        ? "bg-sky-300"
                        : "bg-slate-700"
                  }`}
                />
                <span className={`${index <= progressState.activeStepIndex ? "text-white" : "text-slate-500"} text-sm`}>{step.label}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {canCancel ? (
            <button
              className="inline-flex items-center gap-2 rounded-xl border border-amber-400/40 bg-amber-400/10 px-3 py-2 text-sm text-amber-100 transition hover:bg-amber-400/20 disabled:opacity-50"
              disabled={isCancelling}
              onClick={handleCancelJob}
              type="button"
            >
              <CircleStop className="h-4 w-4" />
              <span>{isCancelling ? "Cancelando..." : currentJob.status === "cancelling" ? "Forzar cancelacion" : "Cancelar operacion"}</span>
            </button>
          ) : null}
          <DeleteJobButton jobId={currentJob.id} />
        </div>
        {cancelError ? <p className="text-xs text-rose-300">{cancelError}</p> : null}
      </Card>
      <Card className="space-y-4">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-emerald-300">Realtime</p>
          <h2 className="mt-2 text-xl font-semibold text-white">Terminal de herramientas</h2>
          <p className="mt-2 text-sm text-slate-400">
            Vista operativa tipo <span className="font-mono text-slate-200">tail -f</span>: muestra fases, herramientas, stdout/stderr y limita lineas ruidosas.
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
            <div className="flex items-center gap-2 text-sm text-slate-300">
              <Clock3 className="h-4 w-4 text-sky-300" />
              <span>Eventos</span>
            </div>
            <p className="mt-3 text-3xl font-semibold text-white">{events.length}</p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
            <div className="flex items-center gap-2 text-sm text-slate-300">
              <Wrench className="h-4 w-4 text-amber-300" />
              <span>Herramientas</span>
            </div>
            <p className="mt-3 text-3xl font-semibold text-white">{new Set(events.map((event) => event.tool).filter(Boolean)).size}</p>
          </div>
          <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
            <div className="flex items-center gap-2 text-sm text-slate-300">
              {currentJob.status === "completed" ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-300" />
              ) : currentJob.status === "failed" || currentJob.status === "cancelled" ? (
                <XCircle className="h-4 w-4 text-rose-300" />
              ) : currentJob.status === "cancelling" ? (
                <CircleStop className="h-4 w-4 animate-pulse text-amber-300" />
              ) : (
                <LoaderCircle className="h-4 w-4 animate-spin text-fuchsia-300" />
              )}
              <span>Status actual</span>
            </div>
            <p className="mt-3 text-2xl font-semibold text-white">{statusCopy(currentJob.status)}</p>
            <p className="mt-1 text-xs text-slate-500">{events.filter((event) => event.kind === "codex.decision").length} decisiones Codex</p>
          </div>
        </div>
        <TerminalLogPanel events={orderedEvents} />
      </Card>
    </div>
  );
}
