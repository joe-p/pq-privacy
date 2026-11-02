import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 120_000,
    hookTimeout: 120_000,
    // LocalNet tests share the same app/account state and are intentionally
    // executed one at a time.
    fileParallelism: false,
  },
});
