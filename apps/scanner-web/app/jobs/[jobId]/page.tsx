import Link from "next/link";
import type { Metadata } from "next";
import { ArrowLeft, FileScan } from "lucide-react";

import { DeleteJobButton } from "@/components/delete-job-button";
import { JobLiveView } from "@/components/job-live-view";
import { fetchJob, fetchJobEvents } from "@/lib/api";

type JobDetailParams = {
  params: Promise<{ jobId: string }>;
};

function sourceArtifactLabel(kind?: string | null): string {
  if (kind === "embedded_apk") return "APK descubierta en firmware";
  if (kind === "embedded_elf") return "binario ELF embebido descubierto en firmware";
  if (kind === "embedded_apex") return "paquete APEX embebido descubierto en firmware";
  if (kind === "embedded_package") return "paquete embebido descubierto en firmware";
  return "artefacto embebido descubierto en firmware";
}

export async function generateMetadata({ params }: JobDetailParams): Promise<Metadata> {
  const { jobId } = await params;
  try {
    const job = await fetchJob(jobId);
    return {
      title: `Job - ${job.artifact_name || jobId}`
    };
  } catch {
    return {
      title: `Job - ${jobId}`
    };
  }
}

export default async function JobDetailPage({ params }: JobDetailParams) {
  const { jobId } = await params;
  const [job, initialEvents] = await Promise.all([fetchJob(jobId), fetchJobEvents(jobId, { tail: 1200 })]);
  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-center gap-3 text-sm text-slate-400">
        <Link className="inline-flex items-center gap-2 hover:text-white" href={job.project_id ? `/projects/${job.project_id}` : "/jobs"}>
          <ArrowLeft className="h-4 w-4" />
          {job.project_id ? "Volver al proyecto" : "Volver a jobs"}
        </Link>
        {job.project_id ? (
          <>
            <span className="text-slate-600">/</span>
            <Link className="hover:text-white" href={`/projects/${job.project_id}`}>
              {job.project_name}
            </Link>
          </>
        ) : null}
      </div>
      <div className="flex items-center justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Job Detail</p>
          <h1 className="mt-2 text-4xl font-semibold text-white">{job.artifact_name}</h1>
          {job.project_description ? <p className="mt-2 max-w-3xl text-sm text-slate-400">{job.project_description}</p> : null}
          {job.analysis_context ? (
            <p className="mt-3 max-w-3xl rounded-2xl border border-white/10 bg-slate-950/70 px-4 py-3 text-sm text-slate-300">
              <span className="font-medium text-white">Contexto del análisis:</span> {job.analysis_context}
            </p>
          ) : null}
          {job.source_job_id ? (
            <div className="mt-4 rounded-2xl border border-cyan-400/20 bg-cyan-400/5 p-4 text-sm text-cyan-50">
              <p>
                Origen: {sourceArtifactLabel(job.source_artifact_kind)}{" "}
                <Link className="underline decoration-cyan-300/30 underline-offset-4 hover:text-white" href={`/results/${job.source_job_id}`}>
                  {job.source_job_id}
                </Link>
                .
              </p>
              {job.source_artifact_path ? <p className="mt-1 break-all text-xs text-cyan-100/70">{job.source_artifact_path}</p> : null}
            </div>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            className="inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-3 py-2 text-sm text-emerald-100 hover:bg-emerald-400/20"
            href={`/results/${job.id}`}
          >
            <FileScan className="h-4 w-4" />
            <span>Ver resultados</span>
          </Link>
          <DeleteJobButton jobId={job.id} />
        </div>
      </div>
      <JobLiveView initialEvents={initialEvents} job={job} />
    </div>
  );
}
