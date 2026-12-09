import { spawnSync } from "node:child_process";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = dirname(fileURLToPath(import.meta.url));
const IS_WIN = process.platform === "win32";

/**
 * Vitest `globalSetup`: runs exactly ONCE, in vitest's main process, before
 * any worker is spawned and before any test file is collected — unlike a
 * per-file `beforeAll`, which runs once PER WORKER, racing every other
 * worker's `beforeAll`s on the same filesystem.
 *
 * Item A repointed every workspace package.json's main/exports at `dist/`
 * (see packages/*\/package.json), so a handful of tests that spawn the CLI
 * as a real subprocess — packages/cli/test/dist-smoke.test.ts,
 * packages/cli/test/sarif.e2e.test.ts, and the two "real CLI ..." tests in
 * packages/cli/test/e2e.test.ts — now need a built `dist/` to resolve their
 * `@scanx-sec/*` imports. On a fresh clone (no dist/, no *.tsbuildinfo), a bare
 * `npx vitest run` never goes through the root package.json's `pretest`
 * hook (that only fires for `npm test`), so those subprocess-spawning test
 * files each tried to build/verify dist/ themselves — and vitest runs test
 * files in parallel workers sharing one filesystem, so those builds raced
 * each other and raced already-running subprocess spawns, producing FLAKY
 * failures ("Unexpected end of JSON input", wrong exit codes) instead of a
 * deterministic pass or a loud, single failure.
 *
 * Building once here, before collection even starts, makes `dist/` fresh
 * and complete before any worker (and therefore any subprocess-spawning
 * test) exists — this is what makes bare `npx vitest run` safe on a fresh
 * clone, not just `npm test`.
 */
export default function setup(): void {
  const result = spawnSync("npx", ["tsc", "-b"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    // npx is a .cmd shim on Windows and needs a shell to spawn; git and node
    // themselves don't (same rule this repo already follows in
    // scripts/validate-live.mjs and packages/cli/test/dist-smoke.test.ts).
    shell: IS_WIN,
    timeout: 120000,
  });
  if (result.status !== 0) {
    throw new Error(
      `vitest globalSetup: npx tsc -b failed (status ${result.status}):\n${result.stdout}\n${result.stderr}`,
    );
  }
}
