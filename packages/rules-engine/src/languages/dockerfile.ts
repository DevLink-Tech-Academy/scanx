import type { DocEntry, DocNode, LanguageSupport } from "./types.js";
import { CONFIG_BASE } from "./config-base.js";

/**
 * Dockerfile — a grammarless text language (no dockerfile grammar is vendored).
 * The document is the FINAL build stage (from the last FROM on): the stage
 * that runs, so "no USER" means the container runs as root. Each instruction
 * name (upper-cased) maps to the list of its argument strings, one list item
 * per occurrence, at its line. Backslash continuations are joined; comments
 * and blank lines are skipped. The document's own line is the stage's FROM.
 */
function instructions(source: string): { name: string; args: string; line: number }[] {
  const out: { name: string; args: string; line: number }[] = [];
  const lines = source.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    let text = lines[i]!;
    if (/^\s*(#|$)/.test(text)) continue;
    while (/\\\s*$/.test(text) && i + 1 < lines.length) {
      i++;
      const next = lines[i]!;
      text = text.replace(/\\\s*$/, " ") + (/^\s*#/.test(next) ? "" : next.trim());
    }
    const m = /^\s*([A-Za-z]+)\s*(.*)$/.exec(text);
    if (m) out.push({ name: m[1]!.toUpperCase(), args: m[2]!.trim(), line: start + 1 });
  }
  return out;
}

function toDoc(source: string): DocNode {
  const all = instructions(source);
  let from = -1;
  all.forEach((ins, k) => { if (ins.name === "FROM") from = k; });
  const stage = from >= 0 ? all.slice(from) : all;
  const docLine = stage[0]?.line ?? 1;
  const entries: DocEntry[] = [];
  for (const ins of stage) {
    let e = entries.find((x) => x.key === ins.name);
    if (!e) { e = { key: ins.name, line: ins.line, value: { kind: "list", line: ins.line, items: [] } }; entries.push(e); }
    (e.value as Extract<DocNode, { kind: "list" }>).items.push({ kind: "scalar", line: ins.line, value: ins.args });
  }
  return { kind: "map", line: docLine, entries };
}

export const dockerfileSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["dockerfile"],
  textDocuments: (source) => [toDoc(source)],
};
