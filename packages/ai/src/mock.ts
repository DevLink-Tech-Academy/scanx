import type { TriageInput, TriageProvider, TriageVerdict } from "./types.js";

const DEFAULT_VERDICT: TriageVerdict = { verdict: "needs-review", confidence: 0.5, rationale: "mock" };

/** Deterministic provider for CLI/e2e tests; no network. */
export class MockProvider implements TriageProvider {
  readonly name = "mock";

  constructor(private readonly scripted?: (item: TriageInput) => TriageVerdict | null) {}

  async triage(items: TriageInput[]): Promise<(TriageVerdict | null)[]> {
    return items.map((item) => (this.scripted ? this.scripted(item) : DEFAULT_VERDICT));
  }
}
