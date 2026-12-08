import { readFileSync, writeFileSync, existsSync } from "node:fs";
import type { Finding } from "./finding.js";

export interface BaselineFile { version: 1; createdAt: string; fingerprints: string[] }

export function loadBaseline(path: string): Set<string> {
  if (!existsSync(path)) return new Set();
  try {
    const data = JSON.parse(readFileSync(path, "utf8")) as BaselineFile;
    return new Set(Array.isArray(data.fingerprints) ? data.fingerprints : []);
  } catch {
    return new Set(); // malformed baseline: warn upstream, never crash the scan
  }
}

export function writeBaseline(path: string, findings: Finding[]): void {
  const file: BaselineFile = {
    version: 1,
    createdAt: new Date().toISOString(),
    fingerprints: [...new Set(findings.map((f) => f.fingerprint))].sort(),
  };
  writeFileSync(path, JSON.stringify(file, null, 2) + "\n", "utf8");
}
