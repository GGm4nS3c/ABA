"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { createProject } from "@/lib/api";

import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export function CreateProjectForm() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim()) {
      setError("Debes indicar un nombre de proyecto.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const project = await createProject(name, description);
      router.push(`/projects/${project.id}`);
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "No fue posible crear el proyecto.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="space-y-4">
      <div>
        <p className="text-xs uppercase tracking-[0.25em] text-amber-300">Nuevo proyecto</p>
        <h2 className="mt-2 text-2xl font-semibold text-white">Organiza varios análisis bajo un mismo contexto</h2>
        <p className="mt-3 text-sm text-slate-400">
          Crea un proyecto una vez y desde ahí podremos cargar APKs, firmwares, ELFs u otros binarios sin mezclar los resultados.
        </p>
      </div>
      <form className="grid gap-4" onSubmit={onSubmit}>
        <input
          className="rounded-xl border border-white/10 bg-slate-950 px-4 py-3 text-sm text-white outline-none"
          placeholder="Nombre del proyecto"
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
        <textarea
          className="min-h-28 rounded-xl border border-white/10 bg-slate-950 px-4 py-3 text-sm text-white outline-none"
          placeholder="Descripción breve del alcance, cliente o activo a analizar"
          value={description}
          onChange={(event) => setDescription(event.target.value)}
        />
        {error ? <p className="text-sm text-rose-300">{error}</p> : null}
        <Button disabled={loading}>{loading ? "Creando proyecto..." : "Crear proyecto"}</Button>
      </form>
    </Card>
  );
}
