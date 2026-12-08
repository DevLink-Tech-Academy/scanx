import { describe, it, expect } from "vitest";
import { loadDiscoveredRules } from "../src/rules-discovery.js";
import { loadRegistry, parityProblems, todoCount } from "../src/coverage.js";

/** Cells still to port. Plan 14 ended at 0; the Ruby column (spec 2026-10-04 §5.1) raised it to 69, and each Ruby phase lowers it. */
const EXPECTED_TODO = 19;

describe("family parity (Plan 14)", () => {
  it("the family registry and the shipped packs agree", async () => {
    const { rules } = await loadDiscoveredRules(process.cwd(), () => {});
    expect(parityProblems(loadRegistry(), rules)).toEqual([]);
  });
  it(`exactly ${EXPECTED_TODO} cells are still to port`, () => {
    expect(todoCount(loadRegistry())).toBe(EXPECTED_TODO);
  });
});

import { readdirSync, readFileSync } from "node:fs";
import { renderCoverage } from "../src/coverage.js";

describe("coverage document (Plan 14)", () => {
  it("docs/coverage.md is generated from the registry (run `npm run build && npm run gen:coverage`)", () => {
    const norm = (s: string) => s.replace(/\r\n/g, "\n");
    const expected = renderCoverage(loadRegistry(), norm(readFileSync("docs/coverage.template.md", "utf8")));
    expect(norm(readFileSync("docs/coverage.md", "utf8"))).toBe(expected);
  });
});

import { readCoverMarkers, depthProblems, depthTodoCount } from "../src/coverage.js";
import { builtinRulesDir } from "../src/rules-discovery.js";

/** Depth targets still to implement (depth-parity phases). Each phase lowers this; the last ends at 0. */
const EXPECTED_DEPTH_TODO = 0;

describe("framework depth (depth parity)", () => {
  it("every catalog target is proved by a covers: marker or ledgered", () => {
    // Every built-in code pack (iac ships config rules only, which no depth catalog covers).
    const packs = readdirSync(builtinRulesDir(), { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name !== "iac" && e.name !== "node_modules")
      .map((e) => `${builtinRulesDir()}/${e.name}`);
    expect(packs.length).toBe(8);
    expect(depthProblems(loadRegistry(), readCoverMarkers(packs))).toEqual([]);
  });
  it(`exactly ${EXPECTED_DEPTH_TODO} depth targets are still to implement`, () => {
    expect(depthTodoCount(loadRegistry())).toBe(EXPECTED_DEPTH_TODO);
  });
});
