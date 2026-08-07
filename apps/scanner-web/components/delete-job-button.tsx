"use client";

import { Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { deleteJob } from "@/lib/api";

export function DeleteJobButton({
  jobId,
  compact = false
}: {
  jobId: string;
  compact?: boolean;
}) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  async function handleDelete() {
    if (!window.confirm("Se eliminará el job, sus resultados y sus artefactos persistidos. ¿Continuar?")) {
      return;
    }
    setLoading(true);
    try {
      await deleteJob(jobId);
      router.push("/jobs");
      router.refresh();
    } catch (error) {
      window.alert(error instanceof Error ? error.message : "No se pudo eliminar el job.");
      router.refresh();
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      className={`inline-flex items-center gap-2 rounded-xl border border-rose-400/30 bg-rose-400/10 px-3 py-2 text-sm text-rose-100 transition hover:bg-rose-400/20 disabled:opacity-50 ${compact ? "px-2.5 py-1.5 text-xs" : ""}`}
      disabled={loading}
      onClick={handleDelete}
      type="button"
    >
      <Trash2 className={compact ? "h-3.5 w-3.5" : "h-4 w-4"} />
      <span>{loading ? "Eliminando..." : "Eliminar"}</span>
    </button>
  );
}
