import Link from "next/link";
import type { Metadata } from "next";

import { CreateProjectForm } from "@/components/create-project-form";
import { ProjectList } from "@/components/project-list";
import { fetchProjects } from "@/lib/api";

export const metadata: Metadata = {
  title: {
    absolute: "Inicio | ABA Scanner"
  }
};

export default async function HomePage() {
  const projects = await fetchProjects();
  return (
    <div className="grid gap-8">
      <header className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.35em] text-amber-300">ABA Scanner</p>
          <h1 className="mt-3 max-w-3xl text-5xl font-semibold tracking-tight text-white">
            Crea un proyecto, agrupa tus análisis y sigue a Codex durante cada escaneo.
          </h1>
        </div>
        <nav className="flex gap-4 text-sm text-slate-300">
          <Link className="hover:text-white" href="/projects">
            Proyectos
          </Link>
          <Link className="hover:text-white" href="/jobs">
            Jobs
          </Link>
          <Link className="hover:text-white" href="/settings">
            Settings
          </Link>
        </nav>
      </header>
      <div className="grid gap-8 lg:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
        <CreateProjectForm />
        <ProjectList limit={8} projects={projects} title="Recientes" />
      </div>
    </div>
  );
}
