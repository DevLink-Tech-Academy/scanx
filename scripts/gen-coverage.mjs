// Regenerates docs/coverage.md from packages/rules/families.yaml (Plan 14). Run after `npm run build`.
import { readFileSync, writeFileSync } from "node:fs";
import { loadRegistry, renderCoverage } from "../packages/cli/dist/coverage.js";

const template = readFileSync("docs/coverage.template.md", "utf8").replace(/\r\n/g, "\n");
writeFileSync("docs/coverage.md", renderCoverage(loadRegistry(), template));
console.log("docs/coverage.md regenerated");
