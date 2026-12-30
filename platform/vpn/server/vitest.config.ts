import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    testTimeout: 30_000,
    // PostgreSQL integration suites intentionally exercise shared global
    // audit/epoch locks. Run their files serially when they are enabled so
    // one suite cannot consume another suite's deterministic interleaving.
    fileParallelism: process.env.TEST_DATABASE_URL === undefined,
  },
});
