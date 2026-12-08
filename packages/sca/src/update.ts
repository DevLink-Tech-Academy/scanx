import { mkdir, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Ecosystem } from "./lockfiles/common.js";
import type { OsvAdvisory } from "./advisories.js";
import { readZip } from "./zip.js";

export const SCA_ECOSYSTEMS: readonly Ecosystem[] = ["npm", "PyPI", "Go", "Packagist", "Maven", "NuGet"];

/** The subset of the fetch API used here, so tests (and proxies) can inject one. */
export type FetchLike = (url: string) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }>;

export interface UpdateOptions {
  dbPath: string;
  /** Base URL of the OSV bucket; `<feedUrl>/<Ecosystem>/all.zip` is fetched. */
  feedUrl: string;
  ecosystems?: readonly Ecosystem[];
  fetchImpl?: FetchLike;
  log?: (m: string) => void;
}

/** Keeps only what matching reads: the index stays a fraction of the archive's size. */
function slim(a: OsvAdvisory): OsvAdvisory {
  return {
    id: a.id,
    ...(a.summary ? { summary: a.summary } : {}),
    ...(a.aliases?.length ? { aliases: a.aliases } : {}),
    ...(a.withdrawn ? { withdrawn: a.withdrawn } : {}),
    ...(a.severity?.length ? { severity: a.severity } : {}),
    affected: (a.affected ?? []).map((x) => ({
      package: x.package,
      ...(x.ranges ? { ranges: x.ranges.filter((r) => r.type !== "GIT") } : {}),
      ...(x.versions ? { versions: x.versions } : {}),
    })),
    ...(a.database_specific ? { database_specific: {
      severity: a.database_specific.severity, cwe_ids: a.database_specific.cwe_ids,
      ...(a.database_specific["malicious-packages-origins"] !== undefined ? { "malicious-packages-origins": true } : {}),
    } } : {}),
  };
}

/**
 * `scanx sca update`: the scanner's ONLY network access, run explicitly, never
 * during a scan. Downloads each ecosystem's OSV archive and writes
 * `<dbPath>/<Ecosystem>/index.json` atomically (temp file + rename), so a
 * failed download leaves the previous index in place. Ecosystems are fetched
 * one at a time; the first failure stops the run (after earlier ones were
 * written) and is thrown with the ecosystem and status in its message.
 */
export async function updateAdvisoryDb(opts: UpdateOptions): Promise<{ ecosystem: Ecosystem; advisories: number }[]> {
  const fetchImpl = opts.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
  const base = opts.feedUrl.replace(/\/+$/, "");
  const done: { ecosystem: Ecosystem; advisories: number }[] = [];
  for (const eco of opts.ecosystems ?? SCA_ECOSYSTEMS) {
    const url = `${base}/${encodeURIComponent(eco)}/all.zip`;
    opts.log?.(`downloading ${url}`);
    const res = await fetchImpl(url);
    if (!res.ok) throw new Error(`sca update: ${eco} download failed (HTTP ${res.status}) from ${url}`);
    const zip = Buffer.from(await res.arrayBuffer());
    const advisories: OsvAdvisory[] = [];
    for (const entry of readZip(zip)) {
      if (!entry.name.endsWith(".json")) continue;
      try { advisories.push(slim(JSON.parse(entry.data().toString("utf8")) as OsvAdvisory)); }
      catch { /* a malformed record is skipped */ }
    }
    const dir = join(opts.dbPath, eco);
    await mkdir(dir, { recursive: true });
    const tmp = join(dir, `index.json.${process.pid}.tmp`);
    await writeFile(tmp, JSON.stringify({ updated: new Date().toISOString(), source: url, advisories }));
    await rename(tmp, join(dir, "index.json"));
    done.push({ ecosystem: eco, advisories: advisories.length });
  }
  return done;
}
