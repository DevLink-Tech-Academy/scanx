import Anthropic from "@anthropic-ai/sdk";
import { ClaudeProvider, DEFAULT_CLAUDE_MODEL, type ClaudeClientLike } from "./claude.js";
import { DEFAULT_OPENAI_COMPATIBLE_MODEL, OpenAICompatibleProvider } from "./openai-compatible.js";
import type { AiSettings, TriageProvider } from "./types.js";

/**
 * Builds a TriageProvider from config + an explicit env record (never reads
 * process.env itself — the CLI passes it, tests pass fakes). Never throws;
 * missing credentials/config surface as `{ error }` for the caller to warn on.
 */
export function createProvider(
  cfg: AiSettings,
  env: Record<string, string | undefined>,
): { provider: TriageProvider } | { error: string } {
  try {
    if (cfg.provider === "claude") {
      const apiKey = env.ANTHROPIC_API_KEY;
      if (!apiKey) return { error: "ANTHROPIC_API_KEY not set — AI triage skipped" };
      const model = cfg.model ?? DEFAULT_CLAUDE_MODEL;
      // Pass the checked key explicitly: the SDK's own `new Anthropic()`
      // default would otherwise resolve the key from the real process
      // environment, breaking the env-record contract.
      const provider = new ClaudeProvider(model, () => (new Anthropic({ apiKey }) as unknown) as ClaudeClientLike);
      return { provider };
    }

    if (cfg.provider === "openai-compatible") {
      if (!cfg.baseUrl) return { error: "AI provider 'openai-compatible' requires baseUrl — AI triage skipped" };
      const apiKey = env.SCANX_AI_API_KEY ?? env.OPENAI_API_KEY ?? env.DEEPSEEK_API_KEY;
      if (!apiKey) {
        return {
          error:
            "no API key found (SCANX_AI_API_KEY / OPENAI_API_KEY / DEEPSEEK_API_KEY) — AI triage skipped",
        };
      }
      const model = cfg.model ?? DEFAULT_OPENAI_COMPATIBLE_MODEL;
      const provider = new OpenAICompatibleProvider(cfg.baseUrl, apiKey, model);
      return { provider };
    }

    return { error: `unknown AI provider '${String(cfg.provider)}' — AI triage skipped` };
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
}
