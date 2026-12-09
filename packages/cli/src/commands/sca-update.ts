import { loadConfig } from "@scanx-sec/core";
import { expandHome, SCA_ECOSYSTEMS, updateAdvisoryDb, type Ecosystem, type FetchLike } from "@scanx-sec/sca";

export interface ScaUpdateOptions {
  /** Comma-separated ecosystems (default: all of SCA_ECOSYSTEMS). */
  ecosystems?: string;
  /** Injected for tests; the real run uses the global fetch. */
  fetchImpl?: FetchLike;
}

/**
 * `scanx sca update [path]`: refreshes the offline OSV database at the
 * config's `sca.dbPath` from `sca.feedUrl`. The only command that touches the
 * network, and only when run explicitly.
 */
export async function runScaUpdate(rootDir: string, opts: ScaUpdateOptions = {}): Promise<{ exitCode: 0 | 2; output: string }> {
  let ecosystems: Ecosystem[] = [...SCA_ECOSYSTEMS];
  if (opts.ecosystems) {
    const asked = opts.ecosystems.split(",").map((e) => e.trim()).filter(Boolean);
    const unknown = asked.filter((e) => !(SCA_ECOSYSTEMS as readonly string[]).includes(e));
    if (unknown.length > 0) {
      return { exitCode: 2, output: `scanx: unknown ecosystem(s): ${unknown.join(", ")} (expected: ${SCA_ECOSYSTEMS.join(", ")})` };
    }
    ecosystems = asked as Ecosystem[];
  }
  const lines: string[] = [];
  try {
    const config = loadConfig(rootDir);
    const dbPath = expandHome(config.sca.dbPath);
    const done = await updateAdvisoryDb({
      dbPath, feedUrl: config.sca.feedUrl, ecosystems,
      ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}),
      log: (m) => lines.push(m),
    });
    for (const d of done) lines.push(`${d.ecosystem}: ${d.advisories} advisories`);
    lines.push(`advisory database updated at ${dbPath}`);
    return { exitCode: 0, output: lines.join("\n") };
  } catch (e) {
    lines.push(`scanx: ${(e as Error).message}`);
    return { exitCode: 2, output: lines.join("\n") };
  }
}
