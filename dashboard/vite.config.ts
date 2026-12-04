import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { conseqReport } from "./vite-plugin-conseq.ts";

export default defineConfig({
  // Relative asset URLs so the built dist/ works from any subpath
  // (e.g. https://host/conseq-dashboard/index.html).
  base: "./",
  plugins: [react(), conseqReport()],
  test: { include: ["tests/**/*.test.ts"] },
});
