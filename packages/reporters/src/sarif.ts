import type { Reporter, ScanReport } from "./types.js";
import type { Finding, Severity, TraceStep } from "@scanx-sec/core";
import { dispatchCandidates } from "./dispatch.js";

export interface SarifReporterOptions {
  /** scanx's own release version (the CLI package's package.json "version"),
   * reported as `runs[0].tool.driver.version`. Passed in rather than read
   * from disk here — the reporters package has no business locating another
   * workspace package's package.json, and a caller-supplied string is
   * trivially testable. */
  toolVersion: string;
}

/** critical/high -> error, medium -> warning, low/info -> note — the SARIF
 * 2.1.0 `result.level` enum has no fifth slot, so this pack's five
 * severities collapse onto SARIF's three the same way GitHub's own
 * consumers expect (error blocks a PR check, warning/note do not). */
const LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error", high: "error", medium: "warning", low: "note", info: "note",
};

interface SarifRule {
  id: string;
  shortDescription: { text: string };
  properties?: { tags: string[] };
}

/** cwe/owasp are the only classification fields on {@link Finding}; both are
 * optional, so a rule with neither contributes no `properties.tags` at all
 * rather than an empty-string-padded array. */
function ruleTags(f: Finding): string[] {
  const tags: string[] = [];
  if (f.cwe) tags.push(f.cwe);
  if (f.owasp) tags.push(f.owasp);
  return tags;
}

/** One `threadFlowLocation` per trace step. `message` carries the step's
 * `note` (why this hop matters: "source", "call getById", "sink", ...) and
 * is omitted entirely for a step with no note, rather than emitting an
 * empty string that would read as "this step has no explanation" when it
 * might simply not have been given one. */
function threadFlowLocation(step: TraceStep) {
  return {
    location: {
      physicalLocation: {
        artifactLocation: { uri: step.file },
        region: { startLine: step.line },
      },
      ...(step.note ? { message: { text: step.note } } : {}),
    },
  };
}

function sarifResult(f: Finding): Record<string, unknown> {
  const result: Record<string, unknown> = {
    ruleId: f.ruleId,
    level: LEVEL[f.severity],
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: { startLine: f.startLine, endLine: f.endLine },
        },
      },
    ],
    // Same stable fingerprint the baseline system already keys on, so
    // GitHub code-scanning's own dedup lines up with ours instead of
    // computing (and potentially disagreeing on) its own.
    // The group key is shared by many results, so it is not a partial fingerprint
    // (those identify one result); it travels in properties.group instead.
    partialFingerprints: { scanxFingerprint: f.fingerprint },
  };
  // Interprocedural findings only: a pattern-rule finding has no `trace` at
  // all, and an empty codeFlows array is worse than omitting the key.
  // A tier-2 fan-out finding (linked across N same-name callees rather than
  // resolved exactly) exposes that width so a consumer can rank it lower.
  const dispatch = dispatchCandidates(f.metadata);
  const properties: Record<string, unknown> = {};
  if (dispatch !== undefined) properties.dispatchCandidates = dispatch;
  if (f.group) properties.group = f.group;
  if (Object.keys(properties).length > 0) result.properties = properties;
  if (f.trace?.length) {
    result.codeFlows = [{ threadFlows: [{ locations: f.trace.map(threadFlowLocation) }] }];
  }
  return result;
}

/**
 * SARIF 2.1.0 output (`--format sarif`), for GitHub code-scanning upload and
 * any other SARIF consumer. Mirrors {@link JsonReporter}'s posture exactly:
 * it reads `report.findings`, which by the time any `Reporter` sees it has
 * already been through baseline/suppression filtering (see
 * packages/cli/src/scan.ts's `runScanWith`) — a suppressed or
 * baseline-matched finding is simply not in the array, so this reporter
 * does not need its own suppression logic to keep it out of the SARIF doc.
 */
export class SarifReporter implements Reporter {
  constructor(private readonly opts: SarifReporterOptions) {}

  format(report: ScanReport): string {
    // One reportingDescriptor per fired ruleId, built from the FIRST finding
    // that rule produced in this run (in `report.findings` order). Some
    // rules' `message` is per-finding-interpolated (e.g. secrets-high-entropy
    // names the identifier), so "the rule message" is necessarily "as seen
    // on its first occurrence this run", not a single static string sourced
    // from a rule registry this package has no dependency on.
    const rules = new Map<string, SarifRule>();
    for (const f of report.findings) {
      if (rules.has(f.ruleId)) continue;
      const tags = ruleTags(f);
      rules.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.message },
        ...(tags.length ? { properties: { tags } } : {}),
      });
    }

    const sarif = {
      $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "scanx",
              version: this.opts.toolVersion,
              rules: [...rules.values()],
            },
          },
          results: report.findings.map(sarifResult),
        },
      ],
    };
    return JSON.stringify(sarif, null, 2);
  }
}
