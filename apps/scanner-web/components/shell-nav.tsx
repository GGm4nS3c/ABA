"use client";

import Link from "next/link";
import type { Route } from "next";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Blocks, FolderTree, House, Layers3, Settings2 } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/components/ui/utils";
import { fetchRuntimeOverview } from "@/lib/api";
import type { RuntimeOverview } from "@/lib/types";

const primaryLinks = [
  { href: "/" as Route, label: "Inicio", icon: House },
  { href: "/projects" as Route, label: "Proyectos", icon: Layers3 },
  { href: "/jobs" as Route, label: "Escaneos", icon: FolderTree },
  { href: "/settings" as Route, label: "Configuración", icon: Settings2 }
];

const settingsLinks = [
  { href: "/settings#runtime", label: "Runtime" },
  { href: "/settings#configs", label: "Configs" },
  { href: "/settings#skills", label: "Skills" },
  { href: "/settings#agents", label: "Agentes" },
  { href: "/settings#tools", label: "Herramientas" }
];

export function ShellNav() {
  const pathname = usePathname();
  const [runtime, setRuntime] = useState<RuntimeOverview | null>(null);

  useEffect(() => {
    fetchRuntimeOverview().then(setRuntime).catch(() => undefined);
  }, []);

  return (
    <aside className="flex h-full flex-col gap-6 rounded-none border-b border-white/10 bg-slate-950/80 px-4 py-5 backdrop-blur lg:sticky lg:top-0 lg:min-h-screen lg:border-b-0 lg:border-r lg:px-5 lg:py-8">
      <div className="flex items-start gap-3">
        <div className="rounded-2xl border border-amber-400/30 bg-amber-400/10 p-2 text-amber-200">
          <Blocks className="h-5 w-5" />
        </div>
        <div>
          <p className="text-xs uppercase tracking-[0.35em] text-amber-300">ABA Scanner</p>
          <p className="mt-2 max-w-[18rem] text-sm text-slate-400">
            Consola Codex-first para análisis estático con decisiones, artefactos y resultados legibles.
          </p>
        </div>
      </div>

      <nav className="grid gap-2">
        {primaryLinks.map((link) => {
          const Icon = link.icon;
          const active = pathname === link.href || (link.href !== "/" && pathname.startsWith(link.href));
          return (
            <Link
              className={cn(
                "flex items-center gap-3 rounded-2xl border px-4 py-3 text-sm transition",
                active
                  ? "border-amber-300/50 bg-amber-300/10 text-white"
                  : "border-white/10 bg-white/5 text-slate-300 hover:border-sky-300/30 hover:text-white"
              )}
              href={link.href}
              key={link.href}
            >
              <Icon className="h-4 w-4" />
              <span>{link.label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="hidden rounded-2xl border border-white/10 bg-white/5 p-4 lg:block">
        <div className="flex items-center justify-between gap-3">
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Runtime</p>
          <Badge tone={runtime?.codex.connected ? "completed" : "failed"}>
            {runtime?.codex.connected ? "Codex up" : "Codex down"}
          </Badge>
        </div>
        <p className="mt-3 text-sm text-slate-300">
          {runtime ? `${runtime.tools.filter((tool) => tool.available).length}/${runtime.tools.length} tools listas` : "Consultando runtime..."}
        </p>
        <p className="mt-2 text-xs text-slate-500">{runtime?.codex.status_text ?? "Sin estado disponible."}</p>
      </div>

      <div className="hidden rounded-2xl border border-white/10 bg-white/5 p-4 lg:block">
        <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Navegación rápida</p>
        <div className="mt-3 grid gap-2 text-sm text-slate-300">
          {settingsLinks.map((link) => (
            <a className="rounded-xl px-3 py-2 hover:bg-slate-900 hover:text-white" href={link.href} key={link.href}>
              {link.label}
            </a>
          ))}
        </div>
      </div>
    </aside>
  );
}
