import type { Finding } from "@scanx-sec/core";

export interface TriageInput {
  finding: Finding;
  snippet: string;
}

export type TriageVerdictKind = "confirmed" | "likely-false-positive" | "needs-review";

export interface TriageVerdict {
  verdict: TriageVerdictKind;
  /** 0..1 — probability the finding is a TRUE positive. */
  confidence: number;
  rationale: string;
  fixSuggestion?: string;
}

export interface TriageProvider {
  readonly name: string;
  /**
   * Same length/order as items; null = no verdict for that finding. Never
   * throws — a request failure (timeout aside, which `triageAll` handles)
   * must call `warn` with the HTTP status or error class+message (never key
   * material or baseUrl credentials) before resolving to an all-null array.
   * `warn` is optional so a caller invoking a provider directly (or a stub
   * like `MockProvider`) is never required to pass one.
   */
  triage(items: TriageInput[], warn?: (m: string) => void): Promise<(TriageVerdict | null)[]>;
}

/** Mirrors ScanxConfig.ai (Task 12). */
export interface AiSettings {
  enabled: boolean;
  provider: "claude" | "openai-compatible";
  model?: string;
  baseUrl?: string;
  batchSize: number;
  timeoutMs: number;
  demoteBelowConfidence?: number;
}
