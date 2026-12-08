import { lineAt, type Dependency, type ParseOptions } from "./common.js";

const tag = (block: string, name: string): string | null =>
  new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`).exec(block)?.[1] ?? null;

/**
 * pom.xml `<dependency>` entries with a version: explicit, or a `${property}`
 * defined in this pom's `<properties>`. A version inherited from a parent /
 * BOM or an undefined property is skipped (with a warning for the property).
 */
export function parsePom(path: string, text: string, opts: ParseOptions): Dependency[] {
  const warn = opts.warn ?? (() => {});
  const props = new Map<string, string>();
  for (const p of text.matchAll(/<properties>([\s\S]*?)<\/properties>/g))
    for (const kv of p[1]!.matchAll(/<([\w.-]+)>\s*([^<]*?)\s*<\/\1>/g)) props.set(kv[1]!, kv[2]!);
  const out: Dependency[] = [];
  for (const d of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const block = d[1]!;
    const g = tag(block, "groupId"), a = tag(block, "artifactId");
    let v = tag(block, "version");
    if (!g || !a || !v) continue;
    const ref = /^\$\{([^}]+)\}$/.exec(v);
    if (ref) {
      const resolved = props.get(ref[1]!);
      if (resolved === undefined || resolved.includes("${")) {
        warn(`${path}: ${g}:${a} version \${${ref[1]}} is not defined in this pom — not checked for advisories`);
        continue;
      }
      v = resolved;
    }
    const artifactAt = d.index! + d[0].indexOf("<artifactId>");
    out.push({ ecosystem: "Maven", name: `${g}:${a}`, version: v, direct: true, line: lineAt(text, artifactAt) });
  }
  return out;
}

/** gradle.lockfile: `group:artifact:version=configurations`. */
export function parseGradleLock(_path: string, text: string, _opts: ParseOptions): Dependency[] {
  const out: Dependency[] = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const m = /^([^#:\s]+):([^:\s]+):([^=\s]+)=/.exec(line.trim());
    if (m) out.push({ ecosystem: "Maven", name: `${m[1]}:${m[2]}`, version: m[3]!, direct: false, line: i + 1 });
  });
  return out;
}
