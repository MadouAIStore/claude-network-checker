import { defineConfig } from "mygo-cli";

export default defineConfig({
  name: "Claude Network Checker",
  slug: "claude-network-checker",
  identifier: "store.madouai.claudenetworkchecker",
  version: "0.1.0",
  copyright: "© 2026 MadouAI",
  license: "MIT",
  devUrl: "http://localhost:5173",
  devCommand: "bun run dev:web",
  buildCommand: "bun run build:web",
  frontendDist: "dist",
  bindings: "src/mygo.ts",
  out: "build",
});
