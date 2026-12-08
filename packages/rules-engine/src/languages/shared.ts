/**
 * For a language whose import/using/package statements never reference
 * another source file by a relative filesystem path (java: types are
 * resolved by fully-qualified name / classpath, not by path), an executor
 * calls this instead of writing its own `() => null`, so the field stays
 * EXPLICIT (a reviewer sees which language deliberately opts out of
 * file-path resolution, and why) rather than repeating an unexplained no-op
 * lambda. java.ts is this helper's only current caller; kotlin.ts, csharp.ts
 * and go.ts share the identical "resolved by name/package, not path" reasoning
 * but each writes its own `() => null` with a one-line rationale comment
 * inline instead of importing this helper — an accepted inconsistency (both
 * forms return null unconditionally), not a functional difference. Same-repo
 * linking for all of these languages instead relies on the taint linker's
 * unique-name index (packages/rules-engine/src/linker.ts), not on
 * `resolveImport`.
 *
 * `exts` is accepted for symmetry with a real resolver's signature (and so a
 * future language that DOES gain file-path imports has an obvious place to
 * add one) but is intentionally unused: this resolver always returns null.
 */
export function sameDirectoryResolver(
  _exts: readonly string[],
): (specifier: string, fromFile: string, files: ReadonlySet<string>) => string | null {
  return () => null;
}

function posixDir(p: string): string {
  const i = p.lastIndexOf("/");
  return i < 0 ? "" : p.slice(0, i);
}

function normalize(p: string): string {
  const out: string[] = [];
  for (const part of p.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (out.length === 0) return "\u0000";
      out.pop();
      continue;
    }
    out.push(part);
  }
  return out.join("/");
}

/**
 * A relative-path import/include resolver, generalized (Task 7) from the TS
 * executor's original `resolveImport`: a specifier starting `./` or `../` is
 * joined against the importing file's directory and PROBED against `files`
 * (repo-relative, forward-slash) with each of `probes` appended in order —
 * `""` first, so an already-extensioned specifier (`./x.php`) matches before
 * any suffix is tried. `probes` is deliberately the caller's full suffix
 * list, not just bare extensions: the TS resolver's own list mixes bare
 * extensions (`.ts`) with directory-index forms (`/index.ts`), and a
 * generalized helper must not assume every language wants the latter.
 *
 * Non-relative specifiers (a bare module/package name) and any specifier that
 * normalizes outside the repo root (`../../etc/passwd`-style escape) resolve
 * to null — the same opaque-boundary contract every `resolveImport` in this
 * codebase follows.
 */
export function relativeResolver(
  probes: readonly string[],
): (specifier: string, fromFile: string, files: ReadonlySet<string>) => string | null {
  return (specifier, fromFile, files) => {
    if (!specifier.startsWith("./") && !specifier.startsWith("../")) return null;
    const base = normalize(`${posixDir(fromFile)}/${specifier}`);
    if (base === "\u0000") return null; // escaped the repo root
    for (const probe of probes) {
      if (files.has(base + probe)) return base + probe;
    }
    return null;
  };
}
