import Anthropic from "@anthropic-ai/sdk";
import { buildMessages, parseVerdicts } from "./prompt.js";
import type { TriageInput, TriageProvider, TriageVerdict } from "./types.js";

/** No date suffix — this is the model alias the provider is pinned to. */
export const DEFAULT_CLAUDE_MODEL = "claude-opus-5";
const MAX_TOKENS = 16000;

/** The slice of the Anthropic SDK client this provider actually calls; lets tests inject a fake. */
export interface ClaudeClientLike {
  messages: {
    create(req: unknown): Promise<{ content: Array<{ type: string; text?: string }> }>;
  };
}

export type ClaudeClientFactory = () => ClaudeClientLike;

export class ClaudeProvider implements TriageProvider {
  readonly name = "claude";
  private readonly client: ClaudeClientLike;
  private readonly model: string;

  /**
   * `clientFactory` injects a fake client in tests. When omitted, the real
   * `new Anthropic()` client is built, which resolves ANTHROPIC_API_KEY from
   * the real process environment itself — callers that must honor an
   * explicit env record (e.g. `createProvider`) should always pass a factory
   * that constructs `new Anthropic({ apiKey })` instead.
   */
  constructor(model: string = DEFAULT_CLAUDE_MODEL, clientFactory?: ClaudeClientFactory) {
    this.model = model;
    this.client = clientFactory ? clientFactory() : ((new Anthropic() as unknown) as ClaudeClientLike);
  }

  async triage(items: TriageInput[], warn?: (m: string) => void): Promise<(TriageVerdict | null)[]> {
    if (items.length === 0) return [];
    try {
      const { system, user } = buildMessages(items);
      const response = await this.client.messages.create({
        model: this.model,
        max_tokens: MAX_TOKENS,
        system,
        messages: [{ role: "user", content: user }],
      });
      const text = response.content
        .filter((block): block is { type: string; text: string } => block.type === "text" && typeof block.text === "string")
        .map((block) => block.text)
        .join("");
      return parseVerdicts(text, items.length);
    } catch (err) {
      // Never key material — only the error class + message (or an SDK status
      // code, when present) ever reaches `warn`.
      const status = (err as { status?: unknown } | null)?.status;
      const detail = err instanceof Error ? `${err.constructor.name}: ${err.message}` : String(err);
      warn?.(`AI triage (claude): request failed${status !== undefined ? ` (HTTP ${status})` : ""} — ${detail}`);
      return items.map(() => null);
    }
  }
}
