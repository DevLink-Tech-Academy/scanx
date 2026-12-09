import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { detectLanguage } from "@scanx-sec/parser";
import { builtinRulesDir, FAMILY_REGISTRY_FILE } from "./rules-discovery.js";
import { EXPECT_MARKER } from "./rules-cmd.js";

/**
 * The family registry (Plan 14): which vulnerability family each built-in rule
 * belongs to, and for every code language either the rules that ship it or a
 * reviewed reason why not. Data only — the engine never reads it; the parity
 * test and the coverage document generator do.
 */
export const COVERAGE_LANGS = ["js", "java", "kt", "py", "go", "php", "cs", "rb"] as const;
export type CoverageLang = (typeof COVERAGE_LANGS)[number];
export type Cell = { rules: string[] } | { na: string } | { todo: string };
export interface Family {
  family: string;
  title: string;
  cwe: string[];
  owasp: string;
  severityNote?: string;
  languages: Record<CoverageLang, Cell>;
  /** Framework depth catalog per language (depth parity). */
  depth?: Partial<Record<CoverageLang, DepthTarget[]>>;
}
export interface ItemRow {
  items: string;
  category: string;
  disposition: string;
  families: string[];
  config: string[];
  extra: string[];
  evidence: string;
  limit: string;
}
export interface Registry { items: ItemRow[]; families: Family[] }
export interface RuleMeta { id: string; severity: string; cwe?: string; owasp?: string }

const SEVERITY = ["info", "low", "medium", "high", "critical"];

export function familiesPath(): string {
  return join(builtinRulesDir(), FAMILY_REGISTRY_FILE);
}

export function loadRegistry(path = familiesPath()): Registry {
  const raw = parse(readFileSync(path, "utf8")) as {
    items?: ItemRow[];
    families?: (Omit<Family, "severityNote"> & { "severity-note"?: string })[];
  };
  return {
    // Missing lists default to empty, so a hand-written row cannot crash rendering.
    items: (raw.items ?? []).map((row) => ({ ...row, families: row.families ?? [], config: row.config ?? [], extra: row.extra ?? [] })),
    families: (raw.families ?? []).map(({ "severity-note": note, ...f }) => {
      // A single CWE written as a scalar is a one-element list (not a string to substring-match).
      const fam = { ...f, cwe: Array.isArray(f.cwe) ? f.cwe : [String(f.cwe)] };
      return note ? { ...fam, severityNote: note } : fam;
    }),
  };
}

const shippedIds = (f: Family): string[] =>
  COVERAGE_LANGS.flatMap((l) => {
    const c = f.languages[l];
    return c && "rules" in c ? c.rules : [];
  });

/** Every way the registry and the shipped rules disagree; empty when they agree. */
export function parityProblems(reg: Registry, rules: readonly RuleMeta[]): string[] {
  const out: string[] = [];
  const byId = new Map(rules.map((r) => [r.id, r]));
  const owner = new Map<string, string>();
  const names = new Set<string>();
  for (const f of reg.families) {
    if (names.has(f.family)) out.push(`duplicate family id ${f.family}`);
    names.add(f.family);
  }
  for (const f of reg.families) {
    for (const lang of COVERAGE_LANGS) {
      const cell = f.languages[lang];
      if (!cell) { out.push(`${f.family}: no cell for ${lang}`); continue; }
      const kinds = (["rules", "na", "todo"] as const).filter((k) => k in cell);
      if (kinds.length !== 1) { out.push(`${f.family}.${lang}: a cell is exactly one of rules / na / todo`); continue; }
      if ("rules" in cell) {
        if (!Array.isArray(cell.rules)) { out.push(`${f.family}.${lang}: rules must be a list of rule ids`); continue; }
        if (cell.rules.length === 0) out.push(`${f.family}.${lang}: a rules cell needs at least one rule id`);
        for (const id of cell.rules) {
          if (!id.startsWith(`${lang}.`)) out.push(`${f.family}.${lang}: ${id} is not a ${lang} rule`);
          if (!byId.has(id)) out.push(`${f.family}.${lang}: ${id} is not shipped`);
          const prev = owner.get(id);
          if (prev !== undefined) out.push(`${id} is in two families: ${prev}, ${f.family}`);
          else owner.set(id, f.family);
        }
        continue;
      }
      const reason = "na" in cell ? cell.na : cell.todo;
      if (!reason || reason.trim() === "") out.push(`${f.family}.${lang}: a ledger cell needs a reason`);
      const same = `${lang}.${f.family}`;
      if (byId.has(same)) out.push(`${f.family}.${lang}: ${same} is shipped — replace the ledger entry with { rules: [${same}] }`);
    }
    const members = shippedIds(f).map((id) => byId.get(id)).filter((r): r is RuleMeta => r !== undefined);
    for (const r of members) {
      if (!r.cwe || !f.cwe.includes(r.cwe)) out.push(`${r.id}: cwe ${r.cwe ?? "(none)"} is not the family's ${f.cwe.join("/")}`);
      if (r.owasp !== f.owasp) out.push(`${r.id}: owasp ${r.owasp ?? "(none)"} is not the family's ${f.owasp}`);
    }
    const levels = members.map((r) => SEVERITY.indexOf(r.severity));
    if (levels.length > 1 && Math.max(...levels) - Math.min(...levels) > 1 && !f.severityNote) {
      out.push(`${f.family}: severities span more than one level (${members.map((r) => `${r.id} ${r.severity}`).join(", ")}) with no severity-note`);
    }
  }
  for (const r of rules) if (!r.id.startsWith("iac.") && !owner.has(r.id)) out.push(`${r.id}: in no family`);
  for (const row of reg.items) {
    for (const f of row.families ?? []) if (!names.has(f)) out.push(`item ${row.items}: unknown family ${f}`);
    for (const c of row.config ?? []) if (!byId.has(c)) out.push(`item ${row.items}: ${c} is not shipped`);
  }
  if (reg.items.length > 0) {
    const referenced = new Set(reg.items.flatMap((row) => row.families ?? []));
    for (const f of names) if (!referenced.has(f)) out.push(`${f}: referenced by no item row`);
  }
  return out;
}

export function todoCount(reg: Registry): number {
  return reg.families.reduce((n, f) => n + COVERAGE_LANGS.filter((l) => "todo" in (f.languages[l] ?? {})).length, 0);
}

/** Shipped ids of a family grouped by rule name (the id after the language prefix), in language order. */
function byRuleName(f: Family): Map<string, CoverageLang[]> {
  const out = new Map<string, CoverageLang[]>();
  for (const l of COVERAGE_LANGS) {
    const c = f.languages[l];
    if (!c || !("rules" in c)) continue;
    for (const id of c.rules) {
      const name = id.slice(id.indexOf(".") + 1);
      out.set(name, [...(out.get(name) ?? []), l]);
    }
  }
  return out;
}

function cellText(c: Cell | undefined): string {
  if (!c) return "—";
  if ("rules" in c) return `✅ ${c.rules.map((id) => `\`${id}\``).join(" ")}`;
  if ("na" in c) return c.na.startsWith("n/a") ? c.na : `— ${c.na}`;
  return `⏳ planned: ${c.todo}`;
}

/** `docs/coverage.md`: the template with its `<!-- items -->` and `<!-- matrix -->` markers filled from the registry. */
export function renderCoverage(reg: Registry, template: string): string {
  const fams = new Map(reg.families.map((f) => [f.family, f]));
  const items = reg.items.map((row) => {
    const parts: string[] = [];
    for (const name of row.families ?? []) {
      const f = fams.get(name);
      if (f) for (const [rule, langs] of byRuleName(f)) parts.push(`\`${rule}\` (${langs.join(" ")})`);
    }
    for (const c of row.config ?? []) parts.push(`\`${c}\` (config)`);
    parts.push(...(row.extra ?? []));
    return `| ${row.items} | ${row.category} | ${row.disposition} | ${parts.join("<br>") || "—"} | ${row.evidence} | ${row.limit} |`;
  });
  const itemsOf = (name: string) => reg.items.filter((r) => (r.families ?? []).includes(name)).map((r) => r.items).join(", ");
  const matrix = reg.families.map((f) => `| ${f.title} | ${itemsOf(f.family)} | ${COVERAGE_LANGS.map((l) => cellText(f.languages[l])).join(" | ")} |`);
  const depthCell = (f: Family, l: CoverageLang): string => {
    const ts = f.depth?.[l];
    if (!ts || ts.length === 0) return "—";
    // Code span per target: `__import__` / `os.exec*` stay literal; `|` would end the table cell.
    const code = (t: DepthTarget): string => `\`${t.target.replace(/\|/g, "\\|")}\``;
    return ts.map((t) => (t.todo !== undefined ? `⏳ ${code(t)}` : t.na !== undefined ? `~~${code(t)}~~` : code(t))).join(", ");
  };
  const depth = reg.families.map((f) => `| ${f.title} | ${COVERAGE_LANGS.map((l) => depthCell(f, l)).join(" | ")} |`);
  // Replacer functions: registry text is inserted literally (no `$&` / `$$` expansion).
  return template
    .replace("<!-- items -->", () => items.join("\n"))
    .replace("<!-- matrix -->", () => matrix.join("\n"))
    .replace("<!-- depth -->", () => depth.join("\n"));
}

/** One framework / API a family must cover in one language (depth parity). */
export interface DepthTarget { target: string; todo?: string; na?: string }
/** A `covers:` marker on a fixture line: which targets that line's expected findings prove. */
export interface CoverMarker { file: string; line: number; ruleIds: string[]; targets: string[] }

// Left boundary: `discovers:` / `recovers:` are not markers (final review M2).
const COVERS_RE = /(?<![\w-])covers:\s*(.+?)\s*(?=(?<![\w-])covers:|expect-finding:|$)/g;

/** `covers:` markers of one fixture file (language-agnostic substring parse, like expect-finding). */
export function parseCoverMarkers(file: string, text: string): CoverMarker[] {
  const out: CoverMarker[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.includes("covers:")) return;
    const targets = [...raw.matchAll(COVERS_RE)]
      .map((m) => m[1]!.replace(/\s*(--%>|-->|\*\/|\*@)\s*$/, "").trim())
      .filter((t) => t !== "");
    if (targets.length === 0) return;
    out.push({ file, line: i + 1, ruleIds: [...raw.matchAll(EXPECT_MARKER)].map((m) => m[1]!), targets });
  });
  return out;
}

/**
 * Every `covers:` marker in the fixture files of the given pack directories —
 * exactly the files `scanx rules test` asserts (top-level `fixtures/*.*` of a
 * detectable language), so a marker only proves a checked expectation.
 */
export function readCoverMarkers(packDirs: string[]): CoverMarker[] {
  const out: CoverMarker[] = [];
  for (const d of packDirs) {
    const dir = join(d, "fixtures");
    if (!existsSync(dir)) continue;
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name).replace(/\\/g, "/");
      if (!e.isFile() || detectLanguage(p) === null) continue;
      out.push(...parseCoverMarkers(p, readFileSync(p, "utf8")));
    }
  }
  return out;
}

/** Catalog vs fixture-marker disagreements; empty when every target is proved or ledgered. */
export function depthProblems(reg: Registry, markers: readonly CoverMarker[]): string[] {
  const out: string[] = [];
  const cellOf = new Map<string, { fam: Family; lang: CoverageLang }>();
  for (const f of reg.families)
    for (const l of COVERAGE_LANGS) {
      const c = f.languages[l];
      if (c && "rules" in c && Array.isArray(c.rules)) for (const id of c.rules) cellOf.set(id, { fam: f, lang: l });
    }
  const proved = new Set<string>();
  for (const mk of markers) {
    if (mk.ruleIds.length === 0) { out.push(`${mk.file}:${mk.line}: covers: without an expect-finding`); continue; }
    for (const id of mk.ruleIds) {
      const cell = cellOf.get(id);
      if (!cell) { out.push(`${mk.file}:${mk.line}: ${id} is in no family`); continue; }
      const known = new Set((cell.fam.depth?.[cell.lang] ?? []).map((t) => t.target));
      for (const t of mk.targets) {
        if (!known.has(t)) out.push(`${mk.file}:${mk.line}: covers: ${t} is not a target of ${cell.fam.family}.${cell.lang}`);
        else proved.add(`${cell.fam.family}\u0000${cell.lang}\u0000${t}`);
      }
    }
  }
  const langs = new Set<string>(COVERAGE_LANGS);
  for (const f of reg.families)
    for (const k of Object.keys(f.depth ?? {})) if (!langs.has(k)) out.push(`${f.family}: unknown depth language ${k}`);
  for (const f of reg.families)
    for (const l of COVERAGE_LANGS) {
      const c = f.languages[l];
      const shipped = c !== undefined && "rules" in c;
      const targets = f.depth?.[l] ?? [];
      if (!shipped) {
        if (targets.length > 0) out.push(`${f.family}.${l}: depth targets on a cell that ships no rules`);
        continue;
      }
      if (targets.length === 0) { out.push(`${f.family}.${l}: a shipped cell needs at least one depth target`); continue; }
      const seen = new Set<string>();
      for (const t of targets) {
        if (seen.has(t.target)) out.push(`${f.family}.${l}: duplicate target ${t.target}`);
        seen.add(t.target);
        const isProved = proved.has(`${f.family}\u0000${l}\u0000${t.target}`);
        const ledgered = t.todo !== undefined || t.na !== undefined;
        if (t.todo !== undefined && t.na !== undefined) out.push(`${f.family}.${l}: target ${t.target} has both todo and na`);
        if (isProved && ledgered) out.push(`${f.family}.${l}: target ${t.target} is proved — remove its todo / na`);
        if (!isProved && !ledgered) out.push(`${f.family}.${l}: target ${t.target} is not proved by any covers: marker (add one, or mark it todo / na)`);
        if (ledgered && !(t.todo ?? t.na ?? "").trim()) out.push(`${f.family}.${l}: target ${t.target} needs a reason`);
      }
    }
  return out;
}

/** Depth targets still marked todo. */
export function depthTodoCount(reg: Registry): number {
  return reg.families.reduce((n, f) => n + Object.values(f.depth ?? {}).flat().filter((t) => t?.todo !== undefined).length, 0);
}
