"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { updateProject } from "@/lib/api";
import type { Project } from "@/lib/types";

import { DeleteProjectButton } from "@/components/delete-project-button";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export function ProjectEditor({ project }: { project: Project }) {
  const router = useRouter();
  const [description, setDescription] = useState(project.description);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await updateProject(project.id, { description });
      router.refresh();
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "No fue posible actualizar el proyecto.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="space-y-4">
      <div>
        <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Proyecto</p>
        <h2 className="mt-2 text-2xl font-semibold text-white">{project.name}</h2>
        <p className="mt-2 text-xs text-slate-500">ID interno: {project.id}</p>
      </div>
      <form className="grid gap-4" onSubmit={onSubmit}>
        <textarea
          className="min-h-32 rounded-xl border border-white/10 bg-slate-950 px-4 py-3 text-sm text-white outline-none"
          placeholder="Describe el objetivo o contexto del proyecto"
          value={description}
          onChange={(event) => setDescription(event.target.value)}
        />
        {error ? <p className="text-sm text-rose-300">{error}</p> : null}
        <Button disabled={loading}>{loading ? "Guardando..." : "Guardar descripción"}</Button>
      </form>
      <div className="border-t border-white/10 pt-4">
        <p className="text-sm text-slate-300">Borrado completo</p>
        <p className="mt-1 text-xs text-slate-500">
          Elimina el proyecto, todos sus escaneos, resultados persistidos en ABA_SCANS, uploads y logs.
        </p>
        <div className="mt-3">
          <DeleteProjectButton projectId={project.id} />
        </div>
      </div>
    </Card>
  );
}
