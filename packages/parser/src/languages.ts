export type LanguageId =
  | "typescript" | "tsx" | "javascript" | "python" | "java"
  | "kotlin" | "csharp" | "php" | "go" | "ruby"
  // Config files (Plan 10): documents for keypath rules, not code.
  | "yaml" | "json" | "toml" | "dockerfile"
  // Plan 12: XML configuration (web.config, web.xml, AndroidManifest.xml) and Java .properties.
  | "xml" | "properties"
  // Views (ASP.NET Razor, Web Forms): pre-processed by their executor into host-language code.
  | "razor" | "aspx";

/**
 * Languages with no grammar: their executor reads the source text directly
 * (`ParserPool` reports them available and never parses them).
 */
export const TEXT_LANGUAGES: ReadonlySet<LanguageId> = new Set<LanguageId>(["dockerfile", "xml", "properties"]);

/**
 * View languages: markup with embedded host-language code. No grammar of their
 * own (`ParserPool` reports them available and never parses them); their
 * executor turns a view into host-language code with the same layout.
 */
export const VIEW_LANGUAGES: ReadonlySet<LanguageId> = new Set<LanguageId>(["razor", "aspx"]);

/** Ruby files named by exact basename, with no extension of their own (spec §7.1). */
const RUBY_BASENAMES: ReadonlySet<string> = new Set(["Rakefile", "Gemfile", "Guardfile"]);

const EXT_MAP: Record<string, LanguageId> = {
  ts: "typescript", mts: "typescript", cts: "typescript",
  tsx: "tsx",
  js: "javascript", jsx: "javascript", mjs: "javascript", cjs: "javascript",
  py: "python",
  java: "java",
  kt: "kotlin", kts: "kotlin",
  cs: "csharp",
  php: "php",
  go: "go",
  rb: "ruby", rake: "ruby", gemspec: "ruby", ru: "ruby",
  yaml: "yaml", yml: "yaml",
  json: "json",
  toml: "toml",
  dockerfile: "dockerfile",
  xml: "xml", config: "xml",
  properties: "properties",
  cshtml: "razor", razor: "razor",
  aspx: "aspx", ascx: "aspx", master: "aspx",
};

export function detectLanguage(filePath: string): LanguageId | null {
  const ext = filePath.split(".").pop()?.toLowerCase() ?? "";
  const known = EXT_MAP[ext];
  if (known) return known; // dockerfile.ts / Dockerfile.py are code
  // Dockerfile, Dockerfile.prod, Dockerfile-dev (no extension of their own).
  const base = filePath.split(/[\\/]/).pop() ?? "";
  if (RUBY_BASENAMES.has(base)) return "ruby"; // exact name: Gemfile.lock is not Ruby code
  if (/^dockerfile([._-][\w.-]+)?$/i.test(base) && !/\.(txt|md)$/i.test(base)) return "dockerfile";
  return null;
}
