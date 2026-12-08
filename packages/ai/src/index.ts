import type { TriageInput, TriageProvider, TriageVerdict } from "./types.js";

export * from "./types.js";
export { buildMessages, parseVerdicts, SYSTEM_PROMPT } from "./prompt.js";
export { ClaudeProvider, DEFAULT_CLAUDE_MODEL } from "./claude.js";
export { OpenAICompatibleProvider, DEFAULT_OPENAI_COMPATIBLE_MODEL } from "./openai-compatible.js";
export { createProvider } from "./factory.js";
export { MockProvider } from "./mock.js";

const TIMEOUT_ERROR = "__scanx_ai_batch_timeout__";

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(TIMEOUT_ERROR)), timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err: unknown) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

function chunk<T>(items: T[], size: number): T[][] {
  if (size <= 0) return items.length === 0 ? [] : [items];
  const batches: T[][] = [];
  for (let start = 0; start < items.length; start += size) {
    batches.push(items.slice(start, start + size));
  }
  return batches;
}

/**
 * Runs `provider.triage` over `items` in batches of `batchSize`. Order is
 * preserved and the result length always equals `items.length`. A batch that
 * times out or whose provider call throws is warned about and contributes
 * nulls at its positions; other batches are unaffected. Never throws.
 */
export async function triageAll(
  provider: TriageProvider,
  items: TriageInput[],
  batchSize: number,
  timeoutMs: number,
  warn: (m: string) => void,
): Promise<(TriageVerdict | null)[]> {
  const results: (TriageVerdict | null)[] = new Array(items.length).fill(null);
  const batches = chunk(items, batchSize);

  let offset = 0;
  for (const batch of batches) {
    const start = offset;
    offset += batch.length;
    try {
      const verdicts = await withTimeout(provider.triage(batch, warn), timeoutMs);
      for (let i = 0; i < batch.length; i++) {
        results[start + i] = verdicts[i] ?? null;
      }
    } catch (err) {
      const isTimeout = err instanceof Error && err.message === TIMEOUT_ERROR;
      const reason = isTimeout ? `timed out after ${timeoutMs}ms` : (err instanceof Error ? err.message : String(err));
      warn(`AI triage: batch of ${batch.length} finding(s) failed (${reason}) — skipping`);
      // results already default to null for [start, start + batch.length)
    }
  }
  return results;
}
