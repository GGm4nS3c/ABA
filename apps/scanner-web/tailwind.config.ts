import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
    "./lib/**/*.{ts,tsx}"
  ],
  theme: {
    extend: {
      colors: {
        canvas: "#0f172a",
        panel: "#111827",
        accent: "#f59e0b",
        ink: "#e5e7eb",
        muted: "#94a3b8",
        line: "#1f2937"
      }
    }
  },
  plugins: []
};

export default config;
