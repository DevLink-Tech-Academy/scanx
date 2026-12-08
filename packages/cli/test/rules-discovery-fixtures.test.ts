import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { discoverRuleFiles } from "../src/rules-discovery.js";

describe("rule discovery skips fixture directories (Plan 10 Task 1)", () => {
  it("a YAML fixture under .scanx/rules/**/fixtures is not loaded as a rule pack", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-fixtures-"));
    const files: Record<string, string> = {
      ".scanx/rules/iac.yaml": "rules: []\n",
      ".scanx/rules/fixtures/pod.yaml": "apiVersion: v1\nkind: Pod\n",
      ".scanx/rules/sub/fixtures/compose.yml": "services: {}\n",
    };
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(join(root, rel, ".."), { recursive: true });
      writeFileSync(join(root, rel), text);
    }
    const found = (await discoverRuleFiles(root)).map((f) => f.file).filter((f) => f.includes("/.scanx/"));
    expect(found.map((f) => f.slice(f.indexOf("/.scanx/")))).toEqual(["/.scanx/rules/iac.yaml"]);
  });
});
