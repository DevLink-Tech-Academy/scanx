import type { TsNode } from "../ast.js";
import type { DocNode, LanguageSupport } from "./types.js";
import { CONFIG_BASE, lineOf } from "./config-base.js";

/**
 * JSON (tree-sitter-json; comments accepted, as in appsettings.json).
 * Verified: document > object > pair[key=string, value]; array > values;
 * string > string_content; number / true / false / null leaves.
 */
function unquote(n: TsNode): string {
  return n.type === "string" ? n.text.slice(1, -1).replace(/\\(["\\/])/g, "$1") : n.text;
}

function toDoc(n: TsNode): DocNode {
  const line = lineOf(n);
  if (n.type === "object") {
    const entries = n.namedChildren.filter((p) => p.type === "pair").flatMap((p) => {
      const k = p.childForFieldName("key"), v = p.childForFieldName("value");
      return k && v ? [{ key: unquote(k), line: lineOf(p), value: toDoc(v) }] : [];
    });
    return { kind: "map", line, entries };
  }
  if (n.type === "array") return { kind: "list", line, items: n.namedChildren.filter((c) => c.type !== "comment").map(toDoc) };
  return { kind: "scalar", line, value: unquote(n) };
}

export const jsonSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["json"],
  // Lockfiles and minified bundles are generated, not configuration.
  generatedFiles: /(^|[\\/])(package-lock|npm-shrinkwrap)\.json$|\.min\.json$/i,
  commentTypes: ["comment"],
  documents: (root) => root.namedChildren.filter((c) => c.type !== "comment").map(toDoc),
};
