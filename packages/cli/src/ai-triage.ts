import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { Finding, ScanxConfig } from "@scanx-sec/core";
// TYPE-ONLY, deliberately: these erase at compile time, so nothing here pulls
// @scanx-sec/ai (and the provider SDKs behind it) onto the CLI's startup path.
// The values live behind the `await import` in createTriageTransform.
import type { TriageInput, TriageProvider, TriageVerdict } from "@scanx-sec/ai";

export type TransformFindings = (findings: Finding[], warn: (m: string) => void) => Promise<Finding[]>;

export interface TriageTransformResult {
  transform: TransformFindings | null;
  warning?: string;
}

const SNIPPET_CONTEXT_LINES = 3;

/**
 * Best-effort ±{@link SNIPPET_CONTEXT_LINES}-line snippet around the finding's
 * sink line, read from `<rootDir>/<finding.file>`. Never throws: an unreadable
 * (or missing) file degrades to a message-only snippet so a single bad path
 * never aborts the whole triage batch.
 */
async function buildSnippet(rootDir: string, finding: Finding): Promise<string> {
  try {
    const content = await readFile(join(rootDir, finding.file), "utf8");
    const lines = content.split(/\r?\n/);
    const idx = finding.startLine - 1;
    const start = Math.max(0, idx - SNIPPET_CONTEXT_LINES);
    const end = Math.min(lines.length, idx + SNIPPET_CONTEXT_LINES + 1);
    const snippet = lines.slice(start, end).join("\n");
    return snippet.trim().length > 0 ? snippet : finding.message;
  } catch {
    return finding.message;
  }
}

function applyVerdict(finding: Finding, verdict: TriageVerdict, demoteBelowConfidence: number | undefined): Finding {
  const ai: Record<string, unknown> = { ...verdict };
  let severity = finding.severity;
  if (demoteBelowConfidence !== undefined && verdict.confidence < demoteBelowConfidence) {
    ai.demoted = true;
    ai.originalSeverity = finding.severity;
    severity = "info";
  }
  // Spread the existing metadata first so unrelated keys (e.g. `interprocedural`)
  // survive; `ai` is added/overwritten, never the whole object clobbered.
  return { ...finding, severity, metadata: { ...finding.metadata, ai } };
}

/**
 * Builds the optional `transformFindings` hook for `runScanWith`. Returns a
 * null transform (never a thrown error) when AI triage is disabled or the
 * provider cannot be resolved (e.g. a missing API key) — the caller surfaces
 * `warning` as a scan warning and the scan proceeds unaffected.
 *
 * ASYNC BECAUSE THE IMPORT IS. `@scanx-sec/ai` carries the provider SDKs, and AI
 * triage is opt-in and off by default, so loading it at module scope would
 * charge every `scanx scan` and every `scanx --help` for a feature almost no
 * run uses. It is imported HERE, after the `cfg.ai.enabled` gate, so a scan
 * with triage disabled never touches it. A failure to load degrades to a
 * warning like any other provider failure — this never throws.
 *
 * `providerOverride` lets tests (and, in principle, other embedders) skip
 * `createProvider` entirely — no network involved.
 */
export async function createTriageTransform(
  cfg: ScanxConfig,
  rootDir: string,
  env: Record<string, string | undefined>,
  providerOverride?: TriageProvider,
): Promise<TriageTransformResult> {
  if (!cfg.ai.enabled) return { transform: null };

  let ai: typeof import("@scanx-sec/ai");
  try {
    ai = await import("@scanx-sec/ai");
  } catch (err) {
    return { transform: null, warning: `ai: triage unavailable — ${(err as Error).message}` };
  }
  const { createProvider, triageAll } = ai;

  const resolved = providerOverride ? { provider: providerOverride } : createProvider(cfg.ai, env);
  if ("error" in resolved) return { transform: null, warning: resolved.error };
  const provider = resolved.provider;
  const { batchSize, timeoutMs, demoteBelowConfidence } = cfg.ai;

  const transform: TransformFindings = async (findings, warn) => {
    if (findings.length === 0) return findings;
    const items: TriageInput[] = await Promise.all(
      findings.map(async (finding) => ({ finding, snippet: await buildSnippet(rootDir, finding) })),
    );
    const verdicts = await triageAll(provider, items, batchSize, timeoutMs, warn);
    const triaged = verdicts.filter((v) => v !== null).length;
    const failed = verdicts.length - triaged;
    // Operator-visible summary line (recorded-refinement §7: the structured
    // `summary.ai: { provider, triaged, failed }` field is deferred; this
    // warnings-channel line is the v1 surface). Only emitted when the
    // transform actually ran (the `findings.length === 0` guard above).
    warn(`ai: triaged ${triaged} finding(s), ${failed} failed`);
    return findings.map((finding, i) => {
      const verdict = verdicts[i];
      return verdict ? applyVerdict(finding, verdict, demoteBelowConfidence) : finding;
    });
  };

  return { transform };
}
