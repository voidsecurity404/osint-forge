import { defineConfig } from "vitest/config";

// Unit tests cover the pure TypeScript modules (layout, i18n, helpers);
// they run in Node, no browser needed.
export default defineConfig({
  test: { include: ["src/**/*.test.ts"], environment: "node" },
});
