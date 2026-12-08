export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AnalyzerName = "sast" | "secrets" | "sca" | "iac";

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

/** Severity names are lowercase-only; anything else is not a Severity. */
export function isSeverity(v: unknown): v is Severity {
  return typeof v === "string" && (SEVERITY_ORDER as readonly string[]).includes(v);
}

/**
 * Fails closed: an unknown threshold would otherwise make every comparison
 * false (indexOf === -1) and silently disable the gate. Callers must validate
 * user input with {@link isSeverity} before it reaches here.
 */
export function severityAtLeast(severity: Severity, threshold: Severity): boolean {
  if (!isSeverity(threshold)) {
    throw new TypeError(
      `unknown severity threshold '${String(threshold)}' (expected lowercase one of: ${SEVERITY_ORDER.join(", ")})`,
    );
  }
  return SEVERITY_ORDER.indexOf(severity) <= SEVERITY_ORDER.indexOf(threshold);
}

export interface TraceStep {
  file: string;
  line: number;
  snippet: string;
  note?: string;
}

/** A finding's root-cause group (declared by its rule's `group`); presentation only. */
export interface FindingGroupRef {
  key: string;
  title: string;
  by: "project" | "file";
}

export interface Finding {
  ruleId: string;
  analyzer: AnalyzerName;
  severity: Severity;
  cwe?: string;
  owasp?: string;
  message: string;
  /** Forward-slash path relative to scan root */
  file: string;
  startLine: number;
  endLine: number;
  trace?: TraceStep[];
  fix?: string;
  fingerprint: string;
  metadata?: Record<string, unknown>;
  /** Root-cause group this finding is reported under; not part of its fingerprint. */
  group?: FindingGroupRef;
}
