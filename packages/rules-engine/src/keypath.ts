import type { DocNode } from "./languages/types.js";
import type { KeypathClause } from "./schema.js";

/**
 * Keypath rules (Plan 10): a path over the language-neutral document model
 * the config executors build (languages/types.ts `DocNode`). ENGINE-GENERIC:
 * nothing here knows YAML, JSON, TOML or Dockerfile syntax.
 *
 * Path syntax: `a.b` keys, `*` any one key, `[*]` any list item, `**` zero or
 * more levels of either, `[-1]` the last list item, `"x.y"` a key containing dots. A map key that itself
 * contains dots (`server.error.include-stacktrace: always`) also matches the
 * equivalent run of segments.
 */
export type KeypathSegment =
  | { kind: "key"; name: string } | { kind: "any" } | { kind: "item" } | { kind: "last" } | { kind: "deep" };

/** The parsed segments, or null for a malformed path. */
export function parseKeypath(path: string): KeypathSegment[] | null {
  const segs: KeypathSegment[] = [];
  let i = 0;
  while (i < path.length) {
    if (path[i] === ".") { i++; continue; }
    if (path.startsWith("[*]", i)) { segs.push({ kind: "item" }); i += 3; continue; }
    if (path.startsWith("[-1]", i)) { segs.push({ kind: "last" }); i += 4; continue; }
    if (path[i] === '"') {
      const j = path.indexOf('"', i + 1);
      if (j < 0) return null;
      segs.push({ kind: "key", name: path.slice(i + 1, j) });
      i = j + 1;
      continue;
    }
    let j = i;
    while (j < path.length && path[j] !== "." && path[j] !== "[") j++;
    const tok = path.slice(i, j);
    if (tok === "") return null;
    segs.push(tok === "**" ? { kind: "deep" } : tok === "*" ? { kind: "any" } : { kind: "key", name: tok });
    i = j;
  }
  return segs.length > 0 ? segs : null;
}

export interface KeypathHit {
  node: DocNode;
  /** The key the node was reached through (null for a list item at the root). */
  key: string | null;
  /** The line of that key / list item. */
  line: number;
  /** The concrete keys and item indexes from the document root. */
  trail: string[];
}

export function evaluateKeypath(doc: DocNode, segs: readonly KeypathSegment[]): KeypathHit[] {
  const out: KeypathHit[] = [];
  const seen = new Set<DocNode>();
  const visit = (node: DocNode, i: number, key: string | null, line: number, trail: string[]): void => {
    if (i === segs.length) {
      if (!seen.has(node)) { seen.add(node); out.push({ node, key, line, trail }); }
      return;
    }
    const seg = segs[i]!;
    if (seg.kind === "deep") {
      visit(node, i + 1, key, line, trail);
      if (node.kind === "map") for (const e of node.entries) visit(e.value, i, e.key, e.line, [...trail, e.key]);
      if (node.kind === "list") node.items.forEach((it, k) => visit(it, i, key, it.line, [...trail, String(k)]));
      return;
    }
    if (seg.kind === "last") {
      if (node.kind === "list" && node.items.length > 0) {
        const k = node.items.length - 1;
        visit(node.items[k]!, i + 1, key, node.items[k]!.line, [...trail, String(k)]);
      }
      return;
    }
    if (seg.kind === "item") {
      if (node.kind === "list") node.items.forEach((it, k) => visit(it, i + 1, key, it.line, [...trail, String(k)]));
      return;
    }
    if (node.kind !== "map") return;
    for (const e of node.entries) {
      if (seg.kind === "any" || e.key === seg.name) {
        visit(e.value, i + 1, e.key, e.line, [...trail, e.key]);
      } else if (e.key.includes(".")) {
        const parts = e.key.split(".");
        const fits = parts.length <= segs.length - i && parts.every((p, k) => {
          const s = segs[i + k]!;
          return s.kind === "any" || (s.kind === "key" && s.name === p);
        });
        if (fits) visit(e.value, i + parts.length, parts[parts.length - 1]!, e.line, [...trail, e.key]);
      }
    }
  };
  visit(doc, 0, null, doc.line, []);
  return out;
}

const NULLISH = new Set(["null", "~", ""]);

/**
 * The hits of one clause in one document that satisfy its key / value
 * conditions (regexes case-insensitive, like route rules'). `absent` is the
 * caller's business: it inverts "some hit".
 */
export function clauseHits(doc: DocNode, c: KeypathClause): KeypathHit[] {
  const segs = parseKeypath(c.path);
  if (!segs) return [];
  const re = (s: string) => new RegExp(s, "i");
  const keyRe = c["key-matches"] !== undefined ? re(c["key-matches"]) : null;
  const valRe = c.matches !== undefined ? re(c.matches) : null;
  const notRe = c["not-matches"] !== undefined ? re(c["not-matches"]) : null;
  const trailRe = c["trail-not-matches"] !== undefined ? re(c["trail-not-matches"]) : null;
  const wantsValue = c.equals !== undefined || valRe !== null || notRe !== null;
  return evaluateKeypath(doc, segs).filter((h) => {
    if (keyRe && (h.key === null || !keyRe.test(h.key))) return false;
    // An ancestor key (OpenAPI `example:` blocks) disqualifies the hit.
    if (trailRe && h.trail.slice(0, -1).some((k) => k.split(".").some((part) => trailRe.test(part)))) return false;
    if (!wantsValue) return true;
    if (h.node.kind !== "scalar") return false;
    const v = h.node.value;
    if (c.equals !== undefined) {
      if (c.equals === null ? !NULLISH.has(v) : v !== String(c.equals)) return false;
    }
    if (valRe && !valRe.test(v)) return false;
    if (notRe && notRe.test(v)) return false;
    return true;
  });
}
