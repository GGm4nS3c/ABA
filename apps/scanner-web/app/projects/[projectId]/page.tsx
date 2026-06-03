import Link from "next/link";
import type { Metadata } from "next";
import { ArrowLeft } from "lucide-react";

import { JobList } from "@/components/job-list";
import { NewScanForm } from "@/components/new-scan-form";
import { ProjectEditor } from "@/components/project-editor";
import { fetchProject, fetchProjectJobs } from "@/lib/api";

type ProjectDetailParams = {
  params: Promise<{ projectId: string }>;
};

export async function generateMetadata({ params }: ProjectDetailParams): Promise<Metadata> {
  const { projectId } = await params;
  try {
    const project = await fetchProject(projectId);
    return {
      title: `Proyecto - ${project.name || projectId}`
    };
  } catch {
    return {
      title: `Proyecto - ${projectId}`
    };
  }
}

export default async function ProjectDetailPage({ params }: ProjectDetailParams) {
  const { projectId } = await params;
  const [project, jobs] = await Promise.all([fetchProject(projectId), fetchProjectJobs(projectId)]);

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-center gap-3 text-sm text-slate-400">
        <Link className="inline-flex items-center gap-2 hover:text-white" href="/projects">
          <ArrowLeft className="h-4 w-4" />
          Volver a proyectos
        </Link>
        <span className="text-slate-600">/</span>
        <span>{project.name}</span>
      </div>
      <div className="grid gap-8 xl:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
        <div className="grid gap-6">
          <ProjectEditor project={project} />
          <NewScanForm projectId={project.id} projectName={project.name} />
        </div>
        <JobList
          emptyCopy="Este proyecto todavía no tiene escaneos."
          heading="Escaneos del proyecto"
          jobs={jobs}
          showProjectName={false}
          showViewAll={false}
          title="Actividad"
        />
      </div>
    </div>
  );
}
