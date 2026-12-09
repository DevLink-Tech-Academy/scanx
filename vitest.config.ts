import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const src = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  resolve: {
    // Workspace package.json "main"/"exports" point at each package's `dist/`
    // (see packages/*/package.json) so a plain `node` process — the built CLI,
    // an npm-installed consumer — can resolve "@scanx-sec/*" without a TS loader
    // (Item A). Tests must exercise live source, not a build that may be stale
    // relative to the working tree, so every bare "@scanx-sec/*" (and the cli
    // package's own name, "scanx") specifier is aliased straight back to its
    // package's `src` entry point here, overriding the published dist-pointing
    // fields for this workspace's own test run only.
    alias: {
      "@scanx-sec/core": src("./packages/core/src/index.ts"),
      "@scanx-sec/parser": src("./packages/parser/src/index.ts"),
      "@scanx-sec/reporters": src("./packages/reporters/src/index.ts"),
      "@scanx-sec/rules-engine": src("./packages/rules-engine/src/index.ts"),
      "@scanx-sec/sast": src("./packages/sast/src/index.ts"),
      "@scanx-sec/secrets": src("./packages/secrets/src/index.ts"),
      "@scanx-sec/sca": src("./packages/sca/src/index.ts"),
      "@scanx-sec/ai": src("./packages/ai/src/index.ts"),
      "@scanx-sec/history": src("./packages/history/src/index.ts"),
      "scanx": src("./packages/cli/src/scan.ts"),
    },
  },
  test: {
    include: ["packages/*/test/**/*.test.ts", "packages/*/src/**/*.test.ts"],
    // Builds dist/ ONCE, before any worker spawns — see vitest.global-setup.ts
    // for why a per-file beforeAll build (which runs once per worker) raced
    // the subprocess-spawning tests on a fresh clone under bare `npx vitest run`.
    globalSetup: ["./vitest.global-setup.ts"],
    // Scan history is on by default; the suite (and every CLI process it spawns)
    // must never record into a real database. History tests use SCANX_TEST_DB_URL.
    env: { SCANX_HISTORY: "off" },
  },
});
