"use client";

import { createProjectJob } from "@/lib/api";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export function NewScanForm({ projectId, projectName }: { projectId: string; projectName: string }) {
  const router = useRouter();
  const [analysisContext, setAnalysisContext] = useState("");
  const [autoAnalyzeEmbeddedArtifacts, setAutoAnalyzeEmbeddedArtifacts] = useState(false);
  const [enableIntelligence, setEnableIntelligence] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) {
      setError("Debes seleccionar un archivo.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await createProjectJob(projectId, {
        analysisContext,
        autoAnalyzeEmbeddedArtifacts,
        enableIntelligence,
        file,
      });
      router.push(`/projects/${projectId}`);
      router.refresh();
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "No fue posible crear el job.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="space-y-4">
      <div>
        <p className="text-xs uppercase tracking-[0.25em] text-amber-300">New Scan</p>
        <h2 className="mt-2 text-2xl font-semibold text-white">Sube un binario a {projectName}</h2>
        <p className="mt-3 text-sm text-slate-400">
          El análisis se ejecutará dentro de este proyecto. La clasificación inicial combina extensión y contenido real del archivo para enrutarlo al lane correcto antes del análisis.
        </p>
      </div>
      <form className="grid gap-4" onSubmit={onSubmit}>
        <div className="grid gap-2">
          <label className="text-sm font-medium text-white" htmlFor="analysis-context">
            Contexto del análisis
          </label>
          <textarea
            id="analysis-context"
            className="min-h-[110px] rounded-xl border border-white/10 bg-slate-950 px-4 py-3 text-sm text-white outline-none"
            placeholder="Firmware de STB DIW252 con Amlogic S905X5M, Entel, Android 14"
            value={analysisContext}
            onChange={(event) => setAnalysisContext(event.target.value)}
          />
          <p className="text-xs text-slate-500">
            Esta descripción ayuda al sistema a entender mejor lo que revisa y mejorar el reporte final. No reemplaza el análisis técnico del archivo.
          </p>
        </div>
        <div className="rounded-2xl border border-white/10 bg-slate-950/70 p-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <label className="text-sm font-medium text-white" htmlFor="auto-embedded-analysis">
                Autoanalizar APKs y binarios embebidos
              </label>
              <p className="text-xs leading-5 text-slate-400">
                Si el firmware trae APKs reviewables o binarios ELF empaquetados, el sistema lanzará jobs hijo automáticamente para revisarlos. Si no existen, no hará nada adicional.
              </p>
            </div>
            <button
              aria-checked={autoAnalyzeEmbeddedArtifacts}
              className={`relative mt-1 inline-flex h-7 w-14 shrink-0 rounded-full border transition ${
                autoAnalyzeEmbeddedArtifacts
                  ? "border-emerald-400/60 bg-emerald-400/30"
                  : "border-white/15 bg-slate-900"
              }`}
              id="auto-embedded-analysis"
              onClick={() => setAutoAnalyzeEmbeddedArtifacts((current) => !current)}
              role="switch"
              type="button"
            >
              <span
                className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow-sm transition ${
                  autoAnalyzeEmbeddedArtifacts ? "left-[1.85rem]" : "left-0.5"
                }`}
              />
            </button>
          </div>
        </div>
        <div className="rounded-2xl border border-amber-400/20 bg-amber-400/5 p-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <label className="text-sm font-medium text-white" htmlFor="enable-intelligence">
                Filtro y revisión IA de observables
              </label>
              <p className="text-xs leading-5 text-slate-400">
                Activa el prefiltro, la revisión semántica de observables y la síntesis Codex del análisis.
              </p>
              <p className="text-xs leading-5 text-amber-200">
                Advertencia: puede consumir muchos tokens en escaneos grandes.
              </p>
            </div>
            <button
              aria-checked={enableIntelligence}
              className={`relative mt-1 inline-flex h-7 w-14 shrink-0 rounded-full border transition ${
                enableIntelligence
                  ? "border-emerald-400/60 bg-emerald-400/30"
                  : "border-white/15 bg-slate-900"
              }`}
              id="enable-intelligence"
              onClick={() => setEnableIntelligence((current) => !current)}
              role="switch"
              type="button"
            >
              <span
                className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow-sm transition ${
                  enableIntelligence ? "left-[1.85rem]" : "left-0.5"
                }`}
              />
            </button>
          </div>
        </div>
        <input
          className="rounded-xl border border-dashed border-white/20 bg-slate-950 px-4 py-3 text-sm text-slate-300"
          type="file"
          accept=".apk,.aab,.ipa,.bin,.img,.fw,.zip,.tar,.tar.gz,.tgz,.elf,.so,.exe,.dll,.msi,.msix,.appx,.msixbundle,.appxbundle"
          onChange={(event) => setFile(event.target.files?.[0] ?? null)}
        />
        {file ? (
          <div className="rounded-xl border border-white/10 bg-slate-950/70 p-3 text-sm text-slate-300">
            <p className="font-medium text-white">{file.name}</p>
            <p className="mt-1 text-xs text-slate-500">{Math.round(file.size / 1024)} KB · se intentará clasificar por contenido antes del lane final.</p>
          </div>
        ) : null}
        {error ? <p className="text-sm text-rose-300">{error}</p> : null}
        <Button disabled={loading}>{loading ? "Creando job..." : "Iniciar análisis"}</Button>
      </form>
    </Card>
  );
}
