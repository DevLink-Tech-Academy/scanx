#!/usr/bin/env node
// Publishes every workspace package to npm in dependency order.
// A version that is already on the registry is skipped, so the script can be
// re-run after a failure. Run `npm run build` first, and `npm login` once.
import { execSync } from "node:child_process";
import { copyFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ORDER = ["core", "parser", "rules", "rules-engine", "secrets", "sca", "sast", "reporters", "ai", "history", "cli"];
const dryRun = process.argv.includes("--dry-run");

const published = (name, version) => {
  try {
    return execSync(`npm view ${name}@${version} version`, { stdio: ["ignore", "pipe", "ignore"] }).toString().trim() === version;
  } catch {
    return false;
  }
};

for (const dir of ORDER) {
  const cwd = join(root, "packages", dir);
  const { name, version } = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8"));
  if (published(name, version)) {
    console.log(`skip     ${name}@${version} (already published)`);
    continue;
  }
  for (const f of ["LICENSE", "NOTICE"]) copyFileSync(join(root, f), join(cwd, f));
  console.log(`publish  ${name}@${version}`);
  execSync(`npm publish --access public${dryRun ? " --dry-run" : ""}`, { cwd, stdio: "inherit" });
}
console.log(dryRun ? "dry run complete" : "all packages published");
