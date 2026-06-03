import type { Metadata } from "next";

import { SettingsEditor } from "@/components/settings-editor";

export const metadata: Metadata = {
  title: "Settings"
};

export default function SettingsPage() {
  return (
    <div className="grid gap-6">
      <header>
        <p className="text-xs uppercase tracking-[0.25em] text-amber-300">Settings</p>
        <h1 className="mt-2 text-4xl font-semibold text-white">Configuracion global del escaner</h1>
      </header>
      <SettingsEditor />
    </div>
  );
}
