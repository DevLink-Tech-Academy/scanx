import type { DocEntry, DocNode, LanguageSupport } from "./types.js";
import { CONFIG_BASE } from "./config-base.js";

/**
 * XML configuration (web.config, web.xml, AndroidManifest.xml, pom.xml) — a
 * grammarless text language: no XML grammar is vendored (tree-sitter-html is
 * not an XML parser), so this is a small hand-written reader.
 *
 * Document model: one document per root element, whose single entry is the
 * root's tag. An element is a map of its attributes as `@name` (a namespace
 * prefix is kept: `@android:debuggable`), its child elements by tag (a tag
 * that repeats becomes a list, in document order) and `#text` for its
 * trimmed text content (CDATA included). Comments, processing instructions
 * and DOCTYPE are skipped; the five predefined entities and character
 * references are decoded; a BOM is stripped.
 *
 * It never throws. Malformed input (an unterminated tag, comment or quote, a
 * mismatched close tag) keeps every element read so far and reports once
 * through `warn`.
 */
/**
 * Deepest element nesting kept. Configuration never nests this deep; a deeper
 * (generated or hostile) document keeps its shallow elements and skips the rest,
 * so neither this reader nor the recursive document walks can exhaust the stack.
 */
export const XML_MAX_DEPTH = 256;

interface Attr { name: string; value: string; line: number }
interface El { tag: string; line: number; attrs: Attr[]; children: El[]; text: string[]; textLine: number }

const ENTITIES: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

function decode(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (m, e: string) => {
    if (e.startsWith("#x")) return safeChar(parseInt(e.slice(2), 16), m);
    if (e.startsWith("#")) return safeChar(parseInt(e.slice(1), 10), m);
    return ENTITIES[e] ?? m;
  });
}

function safeChar(code: number, fallback: string): string {
  try {
    return String.fromCodePoint(code);
  } catch {
    return fallback;
  }
}

function readElements(input: string, warn: (msg: string) => void): El[] {
  const src = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  const newlines: number[] = [];
  for (let k = 0; k < src.length; k++) if (src.charCodeAt(k) === 10) newlines.push(k);
  const lineAt = (idx: number): number => {
    let lo = 0, hi = newlines.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (newlines[mid]! < idx) lo = mid + 1; else hi = mid; }
    return lo + 1;
  };
  const roots: El[] = [];
  const stack: El[] = [];
  // Open elements below XML_MAX_DEPTH: tag names only, never built. Closes are
  // matched by name, as for the built stack, so an unclosed deep element cannot
  // consume a shallower element's close tag.
  const skipped: string[] = [];
  let tooDeep = false;
  const addText = (text: string, at: number) => {
    if (skipped.length > 0) return;
    const top = stack[stack.length - 1];
    if (!top || text.trim() === "") return;
    if (top.text.length === 0) top.textLine = lineAt(at + (text.length - text.trimStart().length));
    top.text.push(text);
  };
  let problem: string | null = null;
  const n = src.length;
  let i = 0;
  while (i < n) {
    if (src.startsWith("<!--", i)) {
      const j = src.indexOf("-->", i + 4);
      if (j < 0) { problem = "unterminated comment"; break; }
      i = j + 3;
      continue;
    }
    if (src.startsWith("<![CDATA[", i)) {
      const j = src.indexOf("]]>", i + 9);
      addText(src.slice(i + 9, j < 0 ? n : j), i + 9);
      if (j < 0) { problem = "unterminated CDATA section"; break; }
      i = j + 3;
      continue;
    }
    if (src.startsWith("<?", i)) {
      const j = src.indexOf("?>", i + 2);
      if (j < 0) { problem = "unterminated processing instruction"; break; }
      i = j + 2;
      continue;
    }
    if (src.startsWith("<!", i)) {
      // DOCTYPE (or another declaration), with an optional [ internal subset ].
      let depth = 0, j = i + 2;
      for (; j < n; j++) {
        const c = src[j];
        if (c === "[") depth++;
        else if (c === "]") depth--;
        else if (c === ">" && depth <= 0) break;
      }
      if (j >= n) { problem = "unterminated declaration"; break; }
      i = j + 1;
      continue;
    }
    if (src[i] === "<" && src[i + 1] === "/") {
      const j = src.indexOf(">", i + 2);
      if (j < 0) { problem = "unterminated close tag"; break; }
      const tag = src.slice(i + 2, j).trim();
      if (skipped.length > 0) {
        const deepAt = skipped.lastIndexOf(tag);
        if (deepAt >= 0) {
          if (deepAt !== skipped.length - 1) problem ??= `element <${skipped[skipped.length - 1]!}> is not closed`;
          skipped.length = deepAt;
          i = j + 1;
          continue;
        }
        // Closes a built element: every skipped element under it was left open.
        problem ??= `element <${skipped[skipped.length - 1]!}> is not closed`;
        skipped.length = 0;
      }
      const at = stack.map((e) => e.tag).lastIndexOf(tag);
      if (at < 0) problem ??= `close tag </${tag}> has no open element`;
      else {
        if (at !== stack.length - 1) problem ??= `element <${stack[stack.length - 1]!.tag}> is not closed`;
        stack.length = at;
      }
      i = j + 1;
      continue;
    }
    if (src[i] === "<") {
      const nameMatch = /^[^\s/>]+/.exec(src.slice(i + 1, i + 257));
      if (!nameMatch) { addText("<", i); i++; continue; }
      const el: El = { tag: nameMatch[0], line: lineAt(i), attrs: [], children: [], text: [], textLine: 0 };
      let j = i + 1 + nameMatch[0].length;
      let closed: "open" | "self" | null = null;
      while (j < n) {
        while (j < n && /\s/.test(src[j]!)) j++;
        if (src.startsWith("/>", j)) { closed = "self"; j += 2; break; }
        if (src[j] === ">") { closed = "open"; j += 1; break; }
        const an = /^[^\s=/>]+/.exec(src.slice(j, j + 257));
        if (!an) { j++; continue; }
        const attrStart = j;
        j += an[0].length;
        while (j < n && /\s/.test(src[j]!)) j++;
        if (src[j] !== "=") { el.attrs.push({ name: an[0], value: "", line: lineAt(attrStart) }); continue; }
        j++;
        while (j < n && /\s/.test(src[j]!)) j++;
        const quote = src[j];
        if (quote !== '"' && quote !== "'") {
          const bare = /^[^\s/>]*/.exec(src.slice(j, j + 4096))![0];
          el.attrs.push({ name: an[0], value: decode(bare), line: lineAt(attrStart) });
          j += bare.length;
          continue;
        }
        const end = src.indexOf(quote, j + 1);
        if (end < 0) { j = n; break; }
        el.attrs.push({ name: an[0], value: decode(src.slice(j + 1, end)), line: lineAt(attrStart) });
        j = end + 1;
      }
      if (!closed) { problem = `unterminated tag <${el.tag}>`; break; }
      if (skipped.length > 0 || stack.length >= XML_MAX_DEPTH) {
        tooDeep = true;
        if (closed === "open") skipped.push(el.tag);
        i = j;
        continue;
      }
      const parent = stack[stack.length - 1];
      if (parent) parent.children.push(el);
      else roots.push(el);
      if (closed === "open") stack.push(el);
      i = j;
      continue;
    }
    const j = src.indexOf("<", i);
    const end = j < 0 ? n : j;
    addText(decode(src.slice(i, end)), i);
    i = end;
  }
  if (!problem && stack.length > 0) problem = `element <${stack[stack.length - 1]!.tag}> is not closed`;
  if (tooDeep) warn(`XML nests deeper than ${XML_MAX_DEPTH} levels; the deeper elements are ignored`);
  if (problem) warn(`malformed XML (${problem}); using the elements read so far`);
  return roots;
}

function toNode(el: El): DocNode {
  const entries: DocEntry[] = el.attrs.map((a) => ({ key: `@${a.name}`, line: a.line, value: { kind: "scalar", line: a.line, value: a.value } }));
  const byTag = new Map<string, El[]>();
  for (const c of el.children) {
    const group = byTag.get(c.tag);
    if (group) group.push(c);
    else byTag.set(c.tag, [c]);
  }
  for (const [tag, group] of byTag) {
    const first = group[0]!;
    entries.push(group.length === 1
      ? { key: tag, line: first.line, value: toNode(first) }
      : { key: tag, line: first.line, value: { kind: "list", line: first.line, items: group.map(toNode) } });
  }
  const text = el.text.join("").trim();
  if (text !== "") entries.push({ key: "#text", line: el.textLine, value: { kind: "scalar", line: el.textLine, value: text } });
  return { kind: "map", line: el.line, entries };
}

export function xmlDocuments(source: string, warn: (msg: string) => void = () => {}): DocNode[] {
  return readElements(source, warn).map((root) => ({
    kind: "map", line: root.line, entries: [{ key: root.tag, line: root.line, value: toNode(root) }],
  }));
}

export const xmlSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["xml"],
  textDocuments: xmlDocuments,
};
