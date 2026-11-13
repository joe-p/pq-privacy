import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    // Proving in WASM takes seconds per circuit.
    testTimeout: 120_000,
    hookTimeout: 120_000,
  },
})
