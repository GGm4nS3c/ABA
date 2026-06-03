import { cn } from "@/components/ui/utils";
import type { HTMLAttributes } from "react";

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("min-w-0 overflow-hidden rounded-2xl border border-white/10 bg-white/5 p-5 shadow-2xl shadow-slate-950/30", className)}
      {...props}
    />
  );
}
