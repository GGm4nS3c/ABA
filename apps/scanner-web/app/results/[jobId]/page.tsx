import Link from "next/link";
import type { Metadata } from "next";
import { ArrowLeft } from "lucide-react";

import { ResultsPanels } from "@/components/results-panels";
import { fetchAnalysis, fetchArtifacts, fetchJob, fetchReport } from "@/lib/api";

type ResultsPageParams = {
  params: Promise<{ jobId: string }>;
};

function sourceArtifactLabel(kind?: string | null): string {
  if (kind === "embedded_apk") return "APK descubierta en firmware";
  if (kind === "embedded_elf") return "binario ELF embebido descubierto en firmware";
  if (kind === "embedded_apex") return "paquete APEX embebido descubierto en firmware";
  if (kind === "embedded_package") return "paquete embebido descubierto en firmware";
  return "artefacto embebido descubierto en firmware";
}

export async function generateMetadata({ params }: ResultsPageParams): Promise<Metadata> {
  const { jobId } = await params;
  try {
    const job = await fetchJob(jobId);
    return {
      title: `Resultados - ${job.artifact_name || jobId}`
    };
  } catch {
    return {
      title: `Resultados - ${jobId}`
    };
  }
}

export default async function ResultsPage({ params }: ResultsPageParams) {
  const { jobId } = await params;
  const job = await fetchJob(jobId);
  const [analysisResult, reportResult, artifactsResult] = await Promise.allSettled([
    fetchAnalysis(jobId),
    fetchReport(jobId),
    fetchArtifacts(jobId),
  ]);
  const analysis = analysisResult.status === "fulfilled" ? analysisResult.value : {};
  const report = reportResult.status === "fulfilled" ? reportResult.value : {};
  const artifacts = artifactsResult.status === "fulfilled" ? artifactsResult.value : [];
  return (
    <div className="grid min-w-0 gap-6">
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
      <header>
        <p className="text-xs uppercase tracking-[0.25em] text-emerald-300">Results</p>
        <h1 className="mt-2 text-4xl font-semibold text-white">Analisis organizado para humanos</h1>
        {job.project_description ? <p className="mt-2 max-w-3xl text-sm text-slate-400">{job.project_description}</p> : null}
        {job.analysis_context ? (
          <p className="mt-3 max-w-4xl rounded-2xl border border-white/10 bg-slate-950/70 px-4 py-3 text-sm text-slate-300">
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
      </header>
      <ResultsPanels analysis={analysis} artifacts={artifacts} job={job} report={report} />
    </div>
  );
}
