/**
 * Paths whose content is documentation, an example or generated lock data — never
 * scanned. Test code is NOT here (FP tuning S4): it is scanned and reported at
 * `secrets.testSeverity` instead (see {@link isTestPath}), because a real
 * credential committed in a test is still leaked.
 */
const IGNORABLE_PATH =
  /(^|\/)docs\/|\.(example|sample)\.|(\.example$|\.sample$)|(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$|\.md$/i;

export function isIgnorablePath(relPath: string): boolean {
  return IGNORABLE_PATH.test(relPath.replace(/\\/g, "/"));
}

/** Directories that hold test data in every ecosystem, on top of `sast.testDirs`. */
export const SECRETS_EXTRA_TEST_DIRS: readonly string[] = Object.freeze(["fixtures"]);

/** Generic test file names (`a.test.ts`, `b.spec.js`, `c.test.yaml`). */
const TEST_FILE_NAME = /\.(test|spec)\.[^/]+$/i;

/**
 * Whether `relPath` is test code (FP tuning S4): a path segment named in `testDirs`
 * (case-insensitive) or a generic `.test.` / `.spec.` file name. Language-specific
 * test file names (`FooTest.java`) come from the analyzer's injected matcher.
 */
export function isTestPath(relPath: string, testDirs: readonly string[]): boolean {
  const parts = relPath.replace(/\\/g, "/").split("/");
  const base = parts.pop() ?? "";
  const dirs = new Set(testDirs.map((d) => d.toLowerCase()));
  return parts.some((p) => dirs.has(p.toLowerCase())) || TEST_FILE_NAME.test(base);
}

const PLACEHOLDER =
  /example|placeholder|changeme|change-me|your[-_]|dummy|sample|<[^>]+>|^x{8,}$|xxxx/i;

/**
 * A value that is (or starts with) a shell / template EXPANSION, not a literal
 * (FP tuning S1): `${VAR:-}`, `$(cmd)`, `{{ var }}`, `%(name)s`, `#{expr}`, or a
 * whole `$VAR` / `$var` (one case: a mixed-case literal with digits such as
 * `$Ecr3tPa55` is not a variable). A literal that merely begins with `$` is not one.
 * A `${VAR:default}` expansion's DEFAULT is a literal of its own: see
 * {@link expansionDefault}.
 */
const EXPANSION = /^(\$\{|\$\(|\{\{|%\([\w.-]*\)[sd]|#\{)|^\$([A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)$/;

export function isExpansion(value: string): boolean {
  return EXPANSION.test(value.trim());
}

/**
 * The literal DEFAULT of a whole `${NAME:default}` / `${NAME:-default}` /
 * `${NAME:=default}` / `${NAME:+alt}` expansion (review I6), or null when there is
 * none (`${NAME}`, `${NAME:-}`, `${NAME:}`, `${NAME:?message}`) or the value is not
 * one such expansion.
 */
export function expansionDefault(value: string): string | null {
  const m = /^\$\{[\w.-]+:[-=+]?([^}]*)\}$/.exec(value.trim());
  if (!m || /^\$\{[\w.-]+:\?/.test(value.trim())) return null;
  return m[1] === "" ? null : m[1]!;
}

export function isPlaceholderValue(value: string): boolean {
  return PLACEHOLDER.test(value) || isExpansion(value);
}
