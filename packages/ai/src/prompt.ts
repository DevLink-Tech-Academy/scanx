import type { TriageInput, TriageVerdict, TriageVerdictKind } from "./types.js";

const VERDICT_KINDS: readonly TriageVerdictKind[] = ["confirmed", "likely-false-positive", "needs-review"];

/** Frozen system prompt: security-triage instructions + output contract. Never carries key/env material. */
export const SYSTEM_PROMPT =
  "You are a security triage assistant reviewing static-analysis findings for a code scanner. " +
  "For each finding you are given (its rule, message, location, code snippet, and any taint trace), " +
  "assess whether it represents a genuine true-positive security issue in its surrounding context, " +
  "or whether it is a likely false positive (e.g. sanitized input, test/mock code, a safe API despite the " +
  "matched pattern). " +
  "Respond with ONLY a JSON array, one object per finding, in the same order and length as the input array. " +
  'Each object has the shape {"verdict": string, "confidence": number, "rationale": string, "fixSuggestion"?: string}. ' +
  `"verdict" must be one of: ${VERDICT_KINDS.join(", ")}. ` +
  '"confidence" is a number between 0 and 1 — the probability the finding is a TRUE positive. ' +
  '"rationale" is a short (1-2 sentence) explanation for the verdict. ' +
  '"fixSuggestion" is an optional short suggestion for how to remediate the issue, if applicable. ' +
  "Do not include any text before or after the JSON array, and do not wrap it in markdown code fences.";

interface TriagePromptFinding {
  index: number;
  ruleId: string;
  message: string;
  cwe: string | undefined;
  file: string;
  line: number;
  snippet: string;
  trace: TriageInput["finding"]["trace"];
}

/** Builds the system + user prompt pair for one triage batch. Keys/env values never enter prompts. */
export function buildMessages(items: TriageInput[]): { system: string; user: string } {
  const payload: TriagePromptFinding[] = items.map((item, index) => ({
    index,
    ruleId: item.finding.ruleId,
    message: item.finding.message,
    cwe: item.finding.cwe,
    file: item.finding.file,
    line: item.finding.startLine,
    snippet: item.snippet,
    trace: item.finding.trace,
  }));
  return { system: SYSTEM_PROMPT, user: JSON.stringify(payload) };
}

/**
 * Finds the first balanced `[` ... `]` block in text, skipping over bracket
 * characters that appear inside JSON string literals so a rationale like
 * "array foo[0]" doesn't throw off the depth count. Returns null when no
 * complete balanced array is present (never throws).
 */
function extractFirstBalancedArray(text: string): string | null {
  const start = text.indexOf("[");
  if (start === -1) return null;

  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === "[") {
      depth += 1;
    } else if (ch === "]") {
      depth -= 1;
      if (depth === 0) {
        return text.slice(start, i + 1);
      }
    }
  }
  return null;
}

function clampConfidence(value: number): number {
  if (value < 0) return 0;
  if (value > 1) return 1;
  return value;
}

function validateEntry(entry: unknown): TriageVerdict | null {
  if (typeof entry !== "object" || entry === null) return null;
  const record = entry as Record<string, unknown>;

  const verdict = record.verdict;
  if (typeof verdict !== "string" || !VERDICT_KINDS.includes(verdict as TriageVerdictKind)) return null;

  const rawConfidence = record.confidence;
  if (typeof rawConfidence !== "number" || !Number.isFinite(rawConfidence)) return null;

  const rationale = record.rationale;
  if (typeof rationale !== "string") return null;

  const fixSuggestion = record.fixSuggestion;
  if (fixSuggestion !== undefined && typeof fixSuggestion !== "string") return null;

  const result: TriageVerdict = {
    verdict: verdict as TriageVerdictKind,
    confidence: clampConfidence(rawConfidence),
    rationale,
  };
  if (typeof fixSuggestion === "string") result.fixSuggestion = fixSuggestion;
  return result;
}

/**
 * Parses a provider's raw response text into exactly `expectedLen` verdicts
 * (padded/trimmed as needed), or an array of `expectedLen` nulls on any
 * failure. Never throws.
 */
export function parseVerdicts(text: string, expectedLen: number): (TriageVerdict | null)[] {
  const allNull = (): (TriageVerdict | null)[] => new Array(expectedLen).fill(null);

  const block = extractFirstBalancedArray(text);
  if (block === null) return allNull();

  let parsed: unknown;
  try {
    parsed = JSON.parse(block);
  } catch {
    return allNull();
  }
  if (!Array.isArray(parsed)) return allNull();

  const result: (TriageVerdict | null)[] = [];
  for (let i = 0; i < expectedLen; i++) {
    result.push(i < parsed.length ? validateEntry(parsed[i]) : null);
  }
  return result;
}
