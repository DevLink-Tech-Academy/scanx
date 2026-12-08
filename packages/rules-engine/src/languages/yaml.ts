import type { TsNode } from "../ast.js";
import type { DocEntry, DocNode, LanguageSupport } from "./types.js";
import { CONFIG_BASE, lineOf } from "./config-base.js";

/**
 * YAML (tree-sitter-yaml). Verified against real parse output:
 * stream > document* > block_node | flow_node; block_mapping >
 * block_mapping_pair[key, value]; flow_mapping > flow_pair[key, value];
 * block_sequence > block_sequence_item > (block_node | flow_node);
 * flow_sequence > flow_node*; flow_node > plain_scalar > string_scalar /
 * boolean_scalar / integer_scalar / ..., or a quoted scalar. Anchors and
 * tags sit beside the content inside a *_node.
 */
const DECORATION = new Set(["anchor", "tag", "comment"]);

function content(n: TsNode): TsNode | null {
  if (n.type !== "block_node" && n.type !== "flow_node") return n;
  const parts = n.namedChildren.filter((c) => !DECORATION.has(c.type));
  return parts.length > 0 ? content(parts[parts.length - 1]!) : null;
}

function scalarText(n: TsNode): string {
  const t = n.text;
  if (n.type === "double_quote_scalar") return t.slice(1, -1).replace(/\\(["\\/])/g, "$1");
  if (n.type === "single_quote_scalar") return t.slice(1, -1).replace(/''/g, "'");
  if (n.type === "block_scalar") return t.replace(/^[|>][^\n]*\n?/, "").replace(/^\s+/gm, "").trimEnd();
  return t.trim();
}

function toDoc(n: TsNode | null, fallbackLine: number): DocNode {
  const c = n ? content(n) : null;
  if (!c) return { kind: "scalar", line: fallbackLine, value: "" };
  const line = lineOf(c);
  if (c.type === "block_mapping" || c.type === "flow_mapping") {
    const entries: DocEntry[] = [];
    for (const p of c.namedChildren) {
      if (p.type !== "block_mapping_pair" && p.type !== "flow_pair") continue;
      const k = p.childForFieldName("key");
      const kc = k ? content(k) : null;
      if (!kc) continue;
      entries.push({ key: scalarText(kc), line: lineOf(p), value: toDoc(p.childForFieldName("value") ?? null, lineOf(p)) });
    }
    return { kind: "map", line, entries };
  }
  if (c.type === "block_sequence") {
    return { kind: "list", line, items: c.namedChildren.filter((i) => i.type === "block_sequence_item").map((i) => toDoc(i.namedChildren.find((x) => x.type !== "comment") ?? null, lineOf(i))) };
  }
  if (c.type === "flow_sequence") {
    return { kind: "list", line, items: c.namedChildren.filter((i) => i.type !== "comment").map((i) => toDoc(i, lineOf(i))) };
  }
  const leaf = c.type === "plain_scalar" && c.namedChildCount === 1 ? c.namedChildren[0]! : c;
  return { kind: "scalar", line, value: scalarText(leaf) };
}

export const yamlSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["yaml"],
  commentTypes: ["comment"],
  documents: (root) =>
    root.namedChildren.filter((d) => d.type === "document").map((d) => {
      const body = d.namedChildren.find((c) => c.type === "block_node" || c.type === "flow_node") ?? null;
      return body ? toDoc(body, lineOf(d)) : { kind: "map", line: lineOf(d), entries: [] };
    }),
};
