import Link from "next/link";
import { FileScan, ScrollText } from "lucide-react";

import { DeleteJobButton } from "@/components/delete-job-button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import type { Job } from "@/lib/types";

function formatJobDate(value: string | null | undefined) {
  if (!value) {
    return "Fecha no disponible";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  const day = String(date.getDate()).padStart(2, "0");
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const year = String(date.getFullYear()).slice(-2);
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  return `${day}/${month}/${year} ${hours}:${minutes}`;
}

export function JobList({
  jobs,
  title = "Jobs",
  heading = "Actividad reciente",
  emptyCopy = "No hay jobs todavía.",
  showProjectName = true,
  showViewAll = true,
}: {
  jobs: Job[];
  title?: string;
  heading?: string;
  emptyCopy?: string;
  showProjectName?: boolean;
  showViewAll?: boolean;
}) {
  return (
    <Card className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">{title}</p>
          <h2 className="mt-2 text-xl font-semibold text-white">{heading}</h2>
        </div>
        {showViewAll ? (
          <Link className="text-sm text-amber-300 hover:text-amber-200" href="/jobs">
            Ver todos
          </Link>
        ) : null}
      </div>
      <div className="space-y-3">
        {jobs.length ? (
          jobs.map((job) => (
            <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4" key={job.id}>
              <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
                <div className="min-w-0">
                  <p className="font-medium text-white">{job.artifact_name}</p>
                  {showProjectName ? (
                    <p className="mt-1 text-sm text-slate-400">
                      {job.project_id ? (
                        <Link className="hover:text-white" href={`/projects/${job.project_id}`}>
                          {job.project_name}
                        </Link>
                      ) : (
                        job.project_name
                      )}
                    </p>
                  ) : null}
                  <p className="mt-1 text-xs text-slate-500">Fecha: {formatJobDate(job.created_at)}</p>
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <Badge tone={job.status}>{job.status}</Badge>
                    <Badge tone={job.phase}>{job.phase}</Badge>
                    <span className="text-xs text-slate-500">{job.artifact_type ?? job.artifact_type_hint ?? "pendiente"}</span>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Link
                    className="inline-flex items-center gap-2 rounded-xl border border-sky-400/30 bg-sky-400/10 px-3 py-2 text-sm text-sky-100 hover:bg-sky-400/20"
                    href={`/jobs/${job.id}`}
                  >
                    <ScrollText className="h-4 w-4" />
                    <span>Log</span>
                  </Link>
                  <Link
                    className="inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-3 py-2 text-sm text-emerald-100 hover:bg-emerald-400/20"
                    href={`/results/${job.id}`}
                  >
                    <FileScan className="h-4 w-4" />
                    <span>Resultados</span>
                  </Link>
                  <DeleteJobButton compact jobId={job.id} />
                </div>
              </div>
            </div>
          ))
        ) : (
          <p className="text-sm text-slate-400">{emptyCopy}</p>
        )}
      </div>
    </Card>
  );
}
