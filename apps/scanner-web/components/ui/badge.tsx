import { cn } from "@/components/ui/utils";
import type { HTMLAttributes } from "react";

const toneMap: Record<string, string> = {
  completed: "border-emerald-400/40 bg-emerald-400/10 text-emerald-200",
  running: "border-sky-400/40 bg-sky-400/10 text-sky-200",
  failed: "border-rose-400/40 bg-rose-400/10 text-rose-200",
  queued: "border-slate-400/40 bg-slate-400/10 text-slate-200",
  warning: "border-amber-400/40 bg-amber-400/10 text-amber-200",
  success: "border-emerald-400/40 bg-emerald-400/10 text-emerald-200",
  info: "border-sky-400/40 bg-sky-400/10 text-sky-200",
  debug: "border-violet-400/40 bg-violet-400/10 text-violet-200",
  error: "border-rose-400/40 bg-rose-400/10 text-rose-200",
  cancelling: "border-amber-400/40 bg-amber-400/10 text-amber-200",
  cancelled: "border-slate-400/40 bg-slate-400/10 text-slate-300",
  classified: "border-cyan-400/40 bg-cyan-400/10 text-cyan-200",
  materializing: "border-indigo-400/40 bg-indigo-400/10 text-indigo-200",
  classification: "border-cyan-400/40 bg-cyan-400/10 text-cyan-200",
  analysis: "border-fuchsia-400/40 bg-fuchsia-400/10 text-fuchsia-200",
  persisted: "border-emerald-400/40 bg-emerald-400/10 text-emerald-200",
  codex_synthesis: "border-amber-400/40 bg-amber-400/10 text-amber-200"
};

export function Badge({
  className,
  children,
  tone,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: string }) {
  const text = (tone ?? (typeof children === "string" ? children : "")).toLowerCase();
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-medium",
        toneMap[text] ?? "border-white/15 bg-white/5 text-slate-200",
        className
      )}
      {...props}
    >
      {children}
    </span>
  );
}
