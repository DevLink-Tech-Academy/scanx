import type { DocEntry, DocNode, LanguageSupport } from "./types.js";
import { CONFIG_BASE } from "./config-base.js";

/**
 * Java .properties (Spring application.properties) — a grammarless text
 * language. The document is one flat map of key -> scalar value: a dotted key
 * (`server.error.include-stacktrace`) matches the equivalent keypath run by
 * the Plan 10 dotted-key rule, so .properties and YAML share rule paths.
 *
 * java.util.Properties syntax: `#` / `!` comment lines, `key=value`,
 * `key: value` or `key value`, a line ending in an odd number of backslashes
 * continues on the next (leading whitespace dropped), and backslash escapes
 * (`\t`, `\n`, `\uXXXX`, `\=`, `\:`, `\ `). A key repeated later wins.
 */
function unescape(s: string): string {
  return s.replace(/\\(u[0-9a-fA-F]{4}|.)/g, (_, e: string) => {
    if (e.length === 5) return String.fromCharCode(parseInt(e.slice(1), 16));
    return ({ t: "\t", n: "\n", r: "\r", f: "\f" } as Record<string, string>)[e] ?? e;
  });
}

function toDoc(source: string): DocNode {
  const lines = source.replace(/^﻿/, "").split(/\r?\n/);
  const entries: DocEntry[] = [];
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    let text = lines[i]!.replace(/^\s+/, "");
    if (text === "" || text[0] === "#" || text[0] === "!") continue;
    // An odd run of trailing backslashes continues the logical line.
    while (/(^|[^\\])(\\\\)*\\$/.test(text) && i + 1 < lines.length) {
      i++;
      text = text.slice(0, -1) + lines[i]!.replace(/^\s+/, "");
    }
    let k = 0;
    while (k < text.length && !/[=:\s]/.test(text[k]!)) k += text[k] === "\\" ? 2 : 1;
    const key = unescape(text.slice(0, k));
    let v = k;
    while (v < text.length && /[ \t\f]/.test(text[v]!)) v++;
    if (text[v] === "=" || text[v] === ":") v++;
    while (v < text.length && /[ \t\f]/.test(text[v]!)) v++;
    const value = unescape(text.slice(v)).trimEnd();
    const line = start + 1;
    const entry: DocEntry = { key, line, value: { kind: "scalar", line, value } };
    const at = entries.findIndex((e) => e.key === key);
    if (at >= 0) entries[at] = entry;
    else entries.push(entry);
  }
  return { kind: "map", line: 1, entries };
}

export const propertiesSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["properties"],
  textDocuments: (source) => [toDoc(source)],
};
