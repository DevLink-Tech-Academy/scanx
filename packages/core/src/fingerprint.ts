import { createHash } from "node:crypto";

/** Strip all whitespace so line shifts / reformatting keep finding identity. */
export function normalizeContext(code: string): string {
  return code.replace(/\s+/g, "");
}

export function computeFingerprint(input: { ruleId: string; file: string; context: string }): string {
  const file = input.file.replace(/\\/g, "/");
  const material = `${input.ruleId}\u0000${file}\u0000${normalizeContext(input.context)}`;
  return createHash("sha256").update(material, "utf8").digest("hex");
}

/** Stable id of a root-cause group: rule id plus scope (a file for `by: file`, "" for `by: project`). */
export function computeGroupKey(ruleId: string, scopeFile: string): string {
  const file = scopeFile.replace(/\\/g, "/");
  return createHash("sha256").update(`group:v1\u0000${ruleId}\u0000${file}`, "utf8").digest("hex").slice(0, 16);
}
