import type { Metadata } from "next";

import { Providers } from "@/components/providers";
import { ShellNav } from "@/components/shell-nav";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "ABA Scanner",
    template: "%s | ABA Scanner"
  },
  description: "Consola web para el escaner con Codex en tiempo real"
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="es">
      <body>
        <Providers>
          <div className="min-h-screen lg:grid lg:grid-cols-[280px_minmax(0,1fr)]">
            <ShellNav />
            <main className="mx-auto min-w-0 w-full max-w-[1600px] overflow-x-hidden px-4 py-6 sm:px-6 lg:px-8 lg:py-8">{children}</main>
          </div>
        </Providers>
      </body>
    </html>
  );
}
