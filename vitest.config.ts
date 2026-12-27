import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    setupFiles: ["test/setup.ts"],
    globalSetup: ["test/global-setup.ts"],
    // Several tests start real processes; on a busy CI machine 5 seconds are not enough for them.
    testTimeout: 30_000,
  },
  coverage: {
    provider: "v8",
    reporter: ["text", "json-summary"],
    include: ["src/**/*.ts"],
    exclude: ["src/**/*.d.ts"],
  },
});
