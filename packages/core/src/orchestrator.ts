import type { Analyzer, ScanTarget, SkipReason } from "./analyzer.js";
import type { Finding } from "./finding.js";
import type { ScanxConfig } from "./config.js";

export interface ScanSummary {
  filesScanned: number;
  /** Files handed to an analyzer but deliberately not scanned (deduped per file). */
  filesSkipped: number;
  /** Files an analyzer could not read (deduped per file); counted as errors, not skips. */
  filesErrored: number;
  durationMs: number;
  warnings: string[];
  analyzerStatus: Record<string, "ok" | "degraded">;
  /** Numeric metrics analyzers reported via `AnalyzerContext.reportMetric`,
   * summed across analyzers by name. Present only when at least one was reported. */
  metrics?: Record<string, number>;
  /** `--config <central file>`: the exclude patterns the scanned repo's own scanx.yaml added. */
  repoExcludes?: string[];
  /** Findings removed by active triage decisions, by decision (present only when any were). */
  triage?: { falsePositive: number; acceptedRisk: number };
}

export interface ScanOutcome { findings: Finding[]; summary: ScanSummary }

/** Reasons worth telling the user about; `ignored-path` is expected policy, so it stays quiet. */
const SKIP_WARNING: Partial<Record<SkipReason, (file: string) => string>> = {
  "too-large": (f) => `skipped large file ${f}`,
  unreadable: (f) => `could not read ${f}`,
  binary: (f) => `skipped binary file ${f}`,
};

/**
 * The skip reason of a per-file skip warning this orchestrator wrote
 * (`[<analyzer>] skipped binary file <path>` …), or null for any other
 * warning — so a log can count them instead of listing every file.
 */
export function skipNoticeReason(warning: string): SkipReason | null {
  const m = /^\[[^\]]+\] ([\s\S]*)$/.exec(warning);
  if (!m) return null;
  for (const [reason, text] of Object.entries(SKIP_WARNING) as [SkipReason, (f: string) => string][]) {
    const prefix = text("");
    if (m[1]!.startsWith(prefix) && m[1]!.length > prefix.length) return reason;
  }
  return null;
}

export async function runAnalyzers(
  analyzers: Analyzer[],
  target: ScanTarget,
  config: ScanxConfig,
): Promise<ScanOutcome> {
  const start = Date.now();
  const warnings: string[] = [];
  const analyzerStatus: Record<string, "ok" | "degraded"> = {};
  const findings: Finding[] = [];
  const skips = new Map<string, SkipReason>();
  const metrics = new Map<string, number>();
  const selfDegraded = new Set<string>();

  const results = await Promise.allSettled(
    analyzers.map((a) =>
      a.run(target, {
        config,
        warn: (m) => warnings.push(`[${a.name}] ${m}`),
        degrade: (m) => { selfDegraded.add(a.name); warnings.push(`[${a.name}] ${m}`); },
        reportSkip: (file, reason) => {
          if (skips.has(file)) return; // dedupe per file
          skips.set(file, reason);
          const text = SKIP_WARNING[reason];
          if (text) warnings.push(`[${a.name}] ${text(file)}`);
        },
        reportMetric: (name, value) => metrics.set(name, (metrics.get(name) ?? 0) + value),
      }),
    ),
  );
  results.forEach((res, i) => {
    const name = analyzers[i].name;
    if (res.status === "fulfilled") {
      analyzerStatus[name] = selfDegraded.has(name) ? "degraded" : "ok";
      findings.push(...res.value);
    } else {
      analyzerStatus[name] = "degraded";
      warnings.push(`[${name}] analyzer failed: ${String(res.reason?.message ?? res.reason)}`);
    }
  });

  let filesSkipped = 0, filesErrored = 0;
  for (const reason of skips.values()) {
    if (reason === "unreadable") filesErrored++;
    else filesSkipped++;
  }

  return {
    findings,
    summary: {
      filesScanned: target.files.length,
      filesSkipped,
      filesErrored,
      durationMs: Date.now() - start,
      warnings,
      analyzerStatus,
      ...(metrics.size > 0 ? { metrics: Object.fromEntries(metrics) } : {}),
    },
  };
}
