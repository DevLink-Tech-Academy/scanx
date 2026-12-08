import type { AnalyzerName, Finding } from "./finding.js";
import type { ScanxConfig } from "./config.js";

export interface ScanTarget {
  rootDir: string;
  /** Root-relative paths with forward slashes */
  files: string[];
}

/** Why an analyzer did not scan a file it was handed. */
export type SkipReason = "too-large" | "binary" | "unreadable" | "ignored-path";

export interface AnalyzerContext {
  config: ScanxConfig;
  warn(message: string): void;
  /**
   * Record that `file` was not scanned. The orchestrator aggregates these into
   * `summary.filesSkipped` / `summary.filesErrored` (deduped per file) and
   * surfaces the noteworthy reasons as warnings.
   */
  reportSkip(file: string, reason: SkipReason): void;
  /**
   * Optional: report a numeric metric for this run (e.g. time spent in a
   * costly pass). The orchestrator sums values reported under the same name
   * across analyzers and attaches the result to `ScanSummary.metrics`, only
   * when at least one metric was reported. Existing analyzers that never call
   * this are unaffected.
   */
  reportMetric?(name: string, value: number): void;
  /**
   * Optional: the run completes, but some of its input could not be analyzed
   * for an unexpected reason (e.g. a mapped grammar failed to load). Like a
   * thrown error, it marks the analyzer degraded (with `message` as a
   * warning); unlike one, the findings it returns are kept.
   */
  degrade?(message: string): void;
}

export interface Analyzer {
  name: AnalyzerName;
  run(target: ScanTarget, ctx: AnalyzerContext): Promise<Finding[]>;
}
