import Link from "next/link";
import { FolderKanban, FolderSearch, ScanSearch } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import type { Project } from "@/lib/types";

function relativeLabel(value: string | null | undefined) {
  if (!value) return "Sin actividad";
  return value;
}

export function ProjectList({
  projects,
  title = "Proyectos",
  limit,
  showViewAll = true,
}: {
  projects: Project[];
  title?: string;
  limit?: number;
  showViewAll?: boolean;
}) {
  const visibleItems = typeof limit === "number" ? projects.slice(0, limit) : projects;

  return (
    <Card className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">{title}</p>
          <h2 className="mt-2 text-xl font-semibold text-white">Espacios de trabajo para agrupar escaneos</h2>
        </div>
        <Link className="text-sm text-amber-300 hover:text-amber-200" href="/projects">
          Ver proyectos
        </Link>
      </div>
      <div className="space-y-3">
        {visibleItems.length ? (
          visibleItems.map((project) => (
            <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4" key={project.id}>
              <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="truncate font-medium text-white">{project.name}</p>
                    <Badge tone="queued">{project.job_count} escaneos</Badge>
                  </div>
                  <p className="mt-2 text-sm text-slate-400">{project.description || "Sin descripción."}</p>
                  <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <span className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-white/5 px-2.5 py-1">
                      <FolderKanban className="h-3.5 w-3.5" />
                      {project.id}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-white/5 px-2.5 py-1">
                      <ScanSearch className="h-3.5 w-3.5" />
                      Último movimiento: {relativeLabel(project.last_job_at)}
                    </span>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Link
                    className="inline-flex items-center gap-2 rounded-xl border border-sky-400/30 bg-sky-400/10 px-3 py-2 text-sm text-sky-100 hover:bg-sky-400/20"
                    href={`/projects/${project.id}`}
                  >
                    <FolderSearch className="h-4 w-4" />
                    <span>Abrir proyecto</span>
                  </Link>
                </div>
              </div>
            </div>
          ))
        ) : (
          <p className="text-sm text-slate-400">Todavía no hay proyectos creados.</p>
        )}
      </div>
    </Card>
  );
}
