import type { Metadata } from "next";

import { ProjectList } from "@/components/project-list";
import { fetchProjects } from "@/lib/api";

export const metadata: Metadata = {
  title: "Proyectos"
};

export default async function ProjectsPage() {
  const projects = await fetchProjects();
  return (
    <div className="grid gap-6">
      <header>
        <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Projects</p>
        <h1 className="mt-2 text-4xl font-semibold text-white">Proyectos de análisis</h1>
        <p className="mt-2 max-w-3xl text-sm text-slate-400">
          Cada proyecto agrupa múltiples escaneos y mantiene el contexto del trabajo sin mezclar APKs, firmware u otros binarios entre sí.
        </p>
      </header>
      <ProjectList projects={projects} showViewAll={false} title="Proyectos" />
    </div>
  );
}
