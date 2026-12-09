import type { Finding, ScanSummary, Severity } from "@scanx-sec/core";

export interface ScanReport {
  findings: Finding[];
  summary: ScanSummary;
  /** `triaged`: findings removed by active triage decisions (JSON always prints it, 0 when absent). */
  stats: { suppressed: number; baselined: number; deduped: number; disabledByConfig: number; triaged?: number };
  failed: boolean;
  failOn: Severity;
  /** At least one analyzer crashed, so the result is incomplete. */
  degraded: boolean;
  /** The process exit code this report corresponds to; computed before formatting. */
  exitCode: 0 | 1 | 2;
}

export interface Reporter {
  format(report: ScanReport): string;
}
