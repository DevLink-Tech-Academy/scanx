import { buildMessages, parseVerdicts } from "./prompt.js";
import type { TriageInput, TriageProvider, TriageVerdict } from "./types.js";

/** Covers DeepSeek's hosted default; self-hosted endpoints typically pass their own model. */
export const DEFAULT_OPENAI_COMPATIBLE_MODEL = "deepseek-chat";

export type FetchLike = typeof fetch;

interface ChatCompletionsResponseBody {
  choices?: Array<{ message?: { content?: string } }>;
}

/** Talks to any OpenAI-Chat-Completions-compatible endpoint (DeepSeek, self-hosted, etc.). */
export class OpenAICompatibleProvider implements TriageProvider {
  readonly name = "openai-compatible";
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly model: string;
  private readonly fetchImpl: FetchLike;

  constructor(baseUrl: string, apiKey: string, model: string = DEFAULT_OPENAI_COMPATIBLE_MODEL, fetchImpl: FetchLike = fetch) {
    this.baseUrl = baseUrl;
    this.apiKey = apiKey;
    this.model = model;
    this.fetchImpl = fetchImpl;
  }

  /** Host only (never credentials) — safe to fold into a warning message. */
  private hostForWarning(): string {
    try { return new URL(this.baseUrl).host; } catch { return "unknown-host"; }
  }

  async triage(items: TriageInput[], warn?: (m: string) => void): Promise<(TriageVerdict | null)[]> {
    if (items.length === 0) return [];
    try {
      const { system, user } = buildMessages(items);
      const url = `${this.baseUrl.replace(/\/$/, "")}/chat/completions`;
      const response = await this.fetchImpl(url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          model: this.model,
          messages: [
            { role: "system", content: system },
            { role: "user", content: user },
          ],
        }),
      });
      if (!response.ok) {
        warn?.(`AI triage (openai-compatible ${this.hostForWarning()}): request failed (HTTP ${response.status})`);
        return items.map(() => null);
      }
      const data = (await response.json()) as ChatCompletionsResponseBody;
      const text = data.choices?.[0]?.message?.content ?? "";
      return parseVerdicts(text, items.length);
    } catch (err) {
      // Never key material — only the error class + message (never `this.apiKey`).
      const detail = err instanceof Error ? `${err.constructor.name}: ${err.message}` : String(err);
      warn?.(`AI triage (openai-compatible ${this.hostForWarning()}): request failed — ${detail}`);
      return items.map(() => null);
    }
  }
}
