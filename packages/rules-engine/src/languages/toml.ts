import type { TsNode } from "../ast.js";
import type { DocEntry, DocNode, LanguageSupport } from "./types.js";
import { CONFIG_BASE, lineOf } from "./config-base.js";

/**
 * TOML (tree-sitter-toml). Verified: document > pair* table* table_array_element*;
 * pair = [key, value] (no fields), key = bare_key | quoted_key | dotted_key
 * (nesting keys); table / table_array_element = [key, pair*]. Dotted keys and
 * table headers are real paths in TOML, so they are nested here.
 */
type MapNode = Extract<DocNode, { kind: "map" }>;
const KEY_TYPES = new Set(["bare_key", "quoted_key", "dotted_key"]);

function keyParts(k: TsNode): string[] {
  if (k.type === "dotted_key") return k.namedChildren.flatMap(keyParts);
  if (k.type === "quoted_key") return [k.text.slice(1, -1)];
  return [k.text];
}

function value(n: TsNode): DocNode {
  const line = lineOf(n);
  if (n.type === "array") return { kind: "list", line, items: n.namedChildren.filter((c) => c.type !== "comment").map(value) };
  if (n.type === "inline_table") {
    const m: MapNode = { kind: "map", line, entries: [] };
    for (const p of n.namedChildren) if (p.type === "pair") addPair(m, p);
    return m;
  }
  let t = n.text;
  if (n.type === "string") t = t.replace(/^("""|'''|"|')([\s\S]*)\1$/, "$2");
  return { kind: "scalar", line, value: t };
}

/** The map at `parts` under `m`, created on the way (a list's last item for an array of tables). */
function descend(m: MapNode, parts: string[], line: number): MapNode {
  let cur = m;
  for (const part of parts) {
    let e = cur.entries.find((x) => x.key === part);
    if (!e) { e = { key: part, line, value: { kind: "map", line, entries: [] } }; cur.entries.push(e); }
    let v = e.value;
    if (v.kind === "list" && v.items.length > 0) v = v.items[v.items.length - 1]!;
    if (v.kind !== "map") return cur;
    cur = v;
  }
  return cur;
}

function addPair(m: MapNode, p: TsNode): void {
  const k = p.namedChildren.find((c) => KEY_TYPES.has(c.type));
  const v = p.namedChildren.find((c) => !KEY_TYPES.has(c.type) && c.type !== "comment");
  if (!k || !v) return;
  const parts = keyParts(k);
  const target = descend(m, parts.slice(0, -1), lineOf(p));
  const entry: DocEntry = { key: parts[parts.length - 1]!, line: lineOf(p), value: value(v) };
  target.entries.push(entry);
}

function toDoc(root: TsNode): DocNode {
  const doc: MapNode = { kind: "map", line: 1, entries: [] };
  for (const c of root.namedChildren) {
    if (c.type === "pair") addPair(doc, c);
    else if (c.type === "table" || c.type === "table_array_element") {
      const k = c.namedChildren.find((x) => KEY_TYPES.has(x.type));
      if (!k) continue;
      const parts = keyParts(k);
      let target: MapNode;
      if (c.type === "table_array_element") {
        const parent = descend(doc, parts.slice(0, -1), lineOf(c));
        const last = parts[parts.length - 1]!;
        let e = parent.entries.find((x) => x.key === last);
        if (!e || e.value.kind !== "list") { e = { key: last, line: lineOf(c), value: { kind: "list", line: lineOf(c), items: [] } }; parent.entries.push(e); }
        target = { kind: "map", line: lineOf(c), entries: [] };
        (e.value as Extract<DocNode, { kind: "list" }>).items.push(target);
      } else {
        target = descend(doc, parts, lineOf(c));
      }
      for (const p of c.namedChildren) if (p.type === "pair") addPair(target, p);
    }
  }
  return doc;
}

export const tomlSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["toml"],
  commentTypes: ["comment"],
  documents: (root) => [toDoc(root)],
};
