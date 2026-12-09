import { readFile, readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { computeFingerprint, type Finding, type Severity } from "@scanx-sec/core";
import { pypiName, type Dependency, type Ecosystem } from "./lockfiles/common.js";
import { compareVersions, cvss3BaseScore } from "./semver.js";

/** The part of an OSV record (https://ossf.github.io/osv-schema/) matching needs. */
export interface OsvEvent { introduced?: string; fixed?: string; last_affected?: string; limit?: string }
export interface OsvAffected {
  package?: { ecosystem?: string; name?: string };
  ranges?: { type?: string; events?: OsvEvent[] }[];
  versions?: string[];
}
export interface OsvAdvisory {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  withdrawn?: string;
  severity?: { type?: string; score?: string }[];
  affected?: OsvAffected[];
  database_specific?: { severity?: string; cwe_ids?: string[]; "malicious-packages-origins"?: unknown };
}

/** OSV id prefixes of malicious-package records (the package itself is the attack): always critical. */
export const MALICIOUS_ID_PREFIXES: readonly string[] = ["MAL-"];

/** Advisories per ecosystem, indexed by (normalised) package name. */
export type AdvisoryDb = Map<Ecosystem, Map<string, OsvAdvisory[]>>;

/** Package-name identity per ecosystem: PEP 503 for PyPI, case-insensitive NuGet / Packagist. */
export function normaliseName(eco: Ecosystem, name: string): string {
  if (eco === "PyPI") return pypiName(name);
  if (eco === "NuGet" || eco === "Packagist") return name.toLowerCase();
  return name;
}

/** Whether `version` falls in one OSV `affected` entry (explicit versions or SEMVER / ECOSYSTEM ranges). */
export function isAffected(eco: Ecosystem, version: string, affected: OsvAffected): boolean {
  if (affected.versions?.some((v) => compareVersions(eco, v, version) === 0)) return true;
  for (const range of affected.ranges ?? []) {
    if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
    if (inRange(eco, version, range.events ?? [])) return true;
  }
  return false;
}

const cmp = (eco: Ecosystem, a: string, b: string): number => (a === "0" ? (b === "0" ? 0 : -1) : b === "0" ? 1 : compareVersions(eco, a, b));

/** OSV evaluation: walk the events in version order; introduced opens, fixed / after-last_affected closes. */
function inRange(eco: Ecosystem, version: string, events: OsvEvent[]): boolean {
  type Point = { kind: "introduced" | "fixed" | "last_affected"; v: string };
  const points = events.flatMap((e): Point[] => (
    e.introduced !== undefined ? [{ kind: "introduced", v: e.introduced }]
      : e.fixed !== undefined ? [{ kind: "fixed", v: e.fixed }]
        : e.last_affected !== undefined ? [{ kind: "last_affected", v: e.last_affected }] : []
  )).sort((a, b) => cmp(eco, a.v, b.v));
  let affected = false;
  for (const p of points) {
    const c = cmp(eco, version, p.v);
    if (p.kind === "introduced") { if (c >= 0) affected = true; }
    else if (p.kind === "fixed") { if (c >= 0) affected = false; }
    else if (c > 0) affected = false;
  }
  return affected;
}

/** The lowest fixed version above `version` in the entries that affect it, if any. */
function firstFix(eco: Ecosystem, version: string, entries: OsvAffected[]): string | null {
  let best: string | null = null;
  for (const a of entries)
    for (const r of a.ranges ?? [])
      for (const e of r.events ?? [])
        if (e.fixed !== undefined && cmp(eco, e.fixed, version) > 0 && (best === null || cmp(eco, e.fixed, best) < 0)) best = e.fixed;
  return best;
}

const DB_SEVERITY: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };

/** CVSS v3 when the advisory carries a scorable vector, else the database's own label, else medium. */
function severityOf(adv: OsvAdvisory): Severity {
  if (MALICIOUS_ID_PREFIXES.some((p) => adv.id.startsWith(p)) || adv.database_specific?.["malicious-packages-origins"] !== undefined) return "critical";
  for (const s of adv.severity ?? []) {
    const score = s.score ? cvss3BaseScore(s.score) : null;
    if (score !== null) return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
  }
  return DB_SEVERITY[(adv.database_specific?.severity ?? "").toUpperCase()] ?? "medium";
}

function addAdvisory(db: Map<string, OsvAdvisory[]>, eco: Ecosystem, adv: OsvAdvisory): void {
  if (!adv || typeof adv.id !== "string" || adv.withdrawn) return;
  const names = new Set<string>();
  for (const a of adv.affected ?? [])
    if (a.package?.ecosystem === eco && typeof a.package.name === "string") names.add(normaliseName(eco, a.package.name));
  for (const n of names) {
    const list = db.get(n);
    if (list) list.push(adv); else db.set(n, [adv]);
  }
}

/**
 * Loads `<dir>/<Ecosystem>/index.json` (written by `updateAdvisoryDb`) or, when
 * there is none, every OSV `*.json` record in `<dir>/<Ecosystem>/`. A missing
 * ecosystem loads as empty with a warning. Never throws for a bad record.
 */
export async function loadAdvisoryDb(dir: string, ecosystems: readonly Ecosystem[], warn: (m: string) => void): Promise<AdvisoryDb> {
  const db: AdvisoryDb = new Map();
  for (const eco of ecosystems) {
    const byName = new Map<string, OsvAdvisory[]>();
    const ecoDir = join(dir, eco);
    try {
      if (!(await stat(ecoDir)).isDirectory()) throw new Error("not a directory");
    } catch {
      warn(`no ${eco} advisories in ${dir} — run \`scanx sca update\``);
      continue; // absent from the db: the caller can tell "no data" from "no advisories"
    }
    db.set(eco, byName);
    try {
      const index = JSON.parse(await readFile(join(ecoDir, "index.json"), "utf8")) as { advisories?: OsvAdvisory[] };
      for (const adv of index.advisories ?? []) addAdvisory(byName, eco, adv);
      continue;
    } catch { /* no index: raw OSV records */ }
    for (const f of await readdir(ecoDir)) {
      if (!f.endsWith(".json")) continue;
      try { addAdvisory(byName, eco, JSON.parse(await readFile(join(ecoDir, f), "utf8")) as OsvAdvisory); }
      catch (e) { warn(`skipping unreadable advisory ${join(ecoDir, f)}: ${(e as Error).message}`); }
    }
  }
  return db;
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** The advisories that name one vulnerability (PYSEC / GHSA / GO records aliasing each other), as groups. */
function aliasGroups(advs: OsvAdvisory[]): OsvAdvisory[][] {
  const parent = new Map<string, string>();
  const find = (x: string): string => { let r = x; while (parent.get(r) !== r) r = parent.get(r)!; parent.set(x, r); return r; };
  const add = (x: string) => { if (!parent.has(x)) parent.set(x, x); };
  for (const a of advs) {
    add(a.id);
    for (const al of a.aliases ?? []) { add(al); parent.set(find(al), find(a.id)); }
  }
  const groups = new Map<string, OsvAdvisory[]>();
  for (const a of advs) {
    const g = groups.get(find(a.id));
    if (g) g.push(a); else groups.set(find(a.id), [a]);
  }
  return [...groups.values()];
}

/** GHSA first (the cross-ecosystem id), then the lowest id: a stable primary for the fingerprint. */
const primaryOf = (g: OsvAdvisory[]): OsvAdvisory =>
  [...g].sort((a, b) => Number(!a.id.startsWith("GHSA-")) - Number(!b.id.startsWith("GHSA-")) || a.id.localeCompare(b.id))[0]!;

/**
 * One finding per (dependency, vulnerability) — aliased records merged, at
 * their highest severity, named by a stable primary id — reported at the
 * dependency's lockfile line with the first fixed version above it.
 */
export function matchAdvisories(file: string, deps: readonly Dependency[], db: AdvisoryDb): Finding[] {
  const out: Finding[] = [];
  for (const d of deps) {
    const candidates = db.get(d.ecosystem)?.get(normaliseName(d.ecosystem, d.name)) ?? [];
    const entriesOf = (adv: OsvAdvisory) => (adv.affected ?? []).filter((a) =>
      a.package?.ecosystem === d.ecosystem && normaliseName(d.ecosystem, a.package?.name ?? "") === normaliseName(d.ecosystem, d.name));
    const hits = [...new Map(candidates.map((a) => [a.id, a])).values()]
      .filter((adv) => entriesOf(adv).some((a) => isAffected(d.ecosystem, d.version, a)));
    for (const group of aliasGroups(hits)) {
      const primary = primaryOf(group);
      const severity = group.map(severityOf).reduce((a, b) => (SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a));
      const fix = firstFix(d.ecosystem, d.version, group.flatMap(entriesOf));
      const aliases = [...new Set(group.flatMap((a) => [a.id, ...(a.aliases ?? [])]))].filter((x) => x !== primary.id).sort();
      const cwe = group.map((a) => a.database_specific?.cwe_ids?.[0]).find((c) => c);
      const summary = primary.summary ?? group.map((a) => a.summary).find((x) => x) ?? aliases[0] ?? "no summary";
      const ruleId = `sca.${d.ecosystem.toLowerCase()}`;
      out.push({
        ruleId, analyzer: "sca", severity,
        ...(cwe ? { cwe } : {}),
        message: `${d.name}@${d.version} is affected by ${primary.id} (${summary}); ${fix ? `fixed in ${fix}` : "no fixed version"}`,
        fix: fix ? `Upgrade ${d.name} to ${fix} or later.` : "No fixed release yet: remove or replace the dependency, or mitigate per the advisory.",
        file, startLine: d.line, endLine: d.line,
        fingerprint: computeFingerprint({ ruleId, file, context: `${d.name}@${d.version}\u0000${primary.id}` }),
        metadata: { advisory: primary.id, aliases, package: d.name, version: d.version, direct: d.direct, fixedIn: fix },
      });
    }
  }
  return out;
}
