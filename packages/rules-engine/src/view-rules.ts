import { computeFingerprint, type Finding } from "@scanx-sec/core";
import type { Rule, ViewClause } from "./schema.js";
import type { ViewSpan } from "./languages/view-types.js";
import { norm } from "./matcher.js";
import { groupRef } from "./group.js";

/**
 * `view:` rules (schema.ts ViewClause) over the spans a view executor reports.
 * Generic filters only: every language fact lives in the executor that made
 * the spans and in the rule's own regexes.
 */

const same = (want: string | number | boolean, have: unknown): boolean =>
  typeof want === "string" && typeof have === "string" ? want.toLowerCase() === have.toLowerCase() : want === have;

/** Whether one span satisfies every key of one clause. */
export function viewSpanMatches(c: ViewClause, span: ViewSpan): boolean {
  if (c.kind && !c.kind.includes(span.kind)) return false;
  if (c.context && !c.context.includes(span.context)) return false;
  if (c["text-matches"] !== undefined && !new RegExp(c["text-matches"]).test(span.text)) return false;
  if (c["text-not-matches"] !== undefined && new RegExp(c["text-not-matches"]).test(span.text)) return false;
  if (c.data) for (const [k, v] of Object.entries(c.data)) if (!same(v, span.data?.[k])) return false;
  if (c.directive) {
    const name = span.data?.name;
    if (c.directive.name !== undefined && (typeof name !== "string" || !new RegExp(c.directive.name, "i").test(name))) return false;
    const attrs = span.data?.attrs as Record<string, unknown> | undefined;
    const value = attrs?.[c.directive.attr.toLowerCase()];
    if (typeof value !== "string") return false;
    if (c.directive.value !== undefined && !new RegExp(c.directive.value, "i").test(value)) return false;
  }
  return true;
}

/**
 * Findings of `view:` rules on one view file's spans: one per matching span,
 * at its view line. Fingerprinted by span kind and text (whitespace-stripped),
 * with an occurrence index so identical outputs in one file stay distinct.
 */
export function viewFindings(rules: readonly Rule[], file: string, spans: readonly ViewSpan[]): Finding[] {
  const out: Finding[] = [];
  for (const rule of rules) {
    const seen = new Map<string, number>();
    for (const span of spans) {
      if (!rule.view!.some((c) => viewSpanMatches(c, span))) continue;
      const base = `${span.kind}\u0000${norm(span.text)}`;
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      out.push({
        ruleId: rule.id, analyzer: "sast", severity: rule.severity,
        cwe: rule.cwe, owasp: rule.owasp, message: rule.message, fix: rule.fix,
        file, startLine: span.line, endLine: span.line + (span.text.match(/\n/g)?.length ?? 0),
        fingerprint: computeFingerprint({ ruleId: rule.id, file, context: `${base}\u0000${n}` }),
        metadata: {}, ...groupRef(rule, file),
      });
    }
  }
  return out;
}
