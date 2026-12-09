/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const apiTarget = process.env.VITE_API_PROXY ?? "http://localhost:8000";

export default defineConfig({
  plugins: [
    react(),
    {
      name: "guardiano-lazy-charts",
      apply: "build",
      generateBundle(_options, bundle) {
        const visited = new Set<string>();
        const visit = (name: string) => {
          const chunk = bundle[name];
          if (visited.has(name) || chunk?.type !== "chunk") return;
          visited.add(name);
          if (Object.keys(chunk.modules).some((id) => id.replaceAll("\\", "/").includes("/recharts/"))) {
            this.error("Chart modules must be loaded through lazy routes");
          }
          chunk.imports.forEach(visit);
        };
        for (const chunk of Object.values(bundle)) {
          if (chunk.type === "chunk" && chunk.isEntry) visit(chunk.fileName);
        }
      },
    },
  ],
  server: {
    proxy: {
      "/api": { target: apiTarget, changeOrigin: true },
    },
  },
  test: {
    maxWorkers: 4,
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
  },
  build: {
    // Keep hashed bundles out of "/assets/", which is an SPA route (see nginx/default.conf.template).
    assetsDir: "static",
    sourcemap: false,
  },
});
