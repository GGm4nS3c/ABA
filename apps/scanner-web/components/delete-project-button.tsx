"use client";

import { Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { deleteProject } from "@/lib/api";

export function DeleteProjectButton({ projectId }: { projectId: string }) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  async function handleDelete() {
    const confirmed = window.confirm(
      "Se eliminará el proyecto completo, todos sus jobs, resultados en ABA_SCANS, uploads y logs. ¿Continuar?"
    );
    if (!confirmed) {
      return;
    }
    setLoading(true);
    try {
      await deleteProject(projectId);
      router.push("/projects");
      router.refresh();
    } catch (error) {
      window.alert(error instanceof Error ? error.message : "No se pudo eliminar el proyecto.");
      router.refresh();
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      className="inline-flex items-center justify-center gap-2 rounded-xl border border-rose-400/30 bg-rose-400/10 px-4 py-2 text-sm font-medium text-rose-100 transition hover:bg-rose-400/20 disabled:cursor-not-allowed disabled:opacity-50"
      disabled={loading}
      onClick={handleDelete}
      type="button"
    >
      <Trash2 className="h-4 w-4" />
      <span>{loading ? "Eliminando proyecto..." : "Eliminar proyecto"}</span>
    </button>
  );
}
