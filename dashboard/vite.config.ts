import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { conseqReport } from "./vite-plugin-conseq.ts";

export default defineConfig({
  plugins: [react(), conseqReport()],
  test: { include: ["tests/**/*.test.ts"] },
});
