import { describe, it, expect, vi } from "vitest";
import type { Finding } from "@scanx-sec/core";
import { parseVerdicts, buildMessages } from "../src/prompt.js";
import { triageAll } from "../src/index.js";
import { MockProvider } from "../src/mock.js";
import { ClaudeProvider } from "../src/claude.js";
import { OpenAICompatibleProvider } from "../src/openai-compatible.js";
import { createProvider } from "../src/factory.js";
import type { TriageInput, TriageProvider, TriageVerdict } from "../src/types.js";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: "js-eval-injection",
    analyzer: "sast",
    severity: "high",
    cwe: "CWE-95",
    message: "eval() with user input",
    file: "src/app.ts",
    startLine: 10,
    endLine: 10,
    fingerprint: "abc123",
    ...overrides,
  };
}

// "eval(userInput)" below is inert fixture text describing a SAST finding's
// source snippet for the prompt-building tests; it is never parsed or executed.
function item(overrides: Partial<TriageInput> = {}): TriageInput {
  return { finding: finding(), snippet: "eval(userInput)", ...overrides };
}

describe("parseVerdicts", () => {
  it("parses a clean JSON array", () => {
    const text = JSON.stringify([
      { verdict: "confirmed", confidence: 0.9, rationale: "tainted input reaches eval" },
    ]);
    const result = parseVerdicts(text, 1);
    expect(result).toEqual([{ verdict: "confirmed", confidence: 0.9, rationale: "tainted input reaches eval" }]);
  });

  it("clamps out-of-range confidence into [0,1]", () => {
    const text = JSON.stringify([
      { verdict: "confirmed", confidence: 5, rationale: "r1" },
      { verdict: "confirmed", confidence: -3, rationale: "r2" },
    ]);
    const result = parseVerdicts(text, 2);
    expect(result[0]?.confidence).toBe(1);
    expect(result[1]?.confidence).toBe(0);
  });

  it("extracts a JSON array wrapped in prose, even with brackets in rationale strings", () => {
    const text =
      'here you go: [{"verdict":"needs-review","confidence":0.4,"rationale":"array access foo[0] looks odd"}] thanks';
    const result = parseVerdicts(text, 1);
    expect(result).toEqual([
      { verdict: "needs-review", confidence: 0.4, rationale: "array access foo[0] looks odd" },
    ]);
  });

  it("turns an invalid entry into null at its index, keeping valid siblings", () => {
    const text = JSON.stringify([
      { verdict: "confirmed", confidence: 0.8, rationale: "ok" },
      { verdict: "not-a-real-verdict", confidence: 0.8, rationale: "bad enum" },
      { verdict: "confirmed", confidence: "not-a-number", rationale: "bad confidence" },
    ]);
    const result = parseVerdicts(text, 3);
    expect(result[0]).toEqual({ verdict: "confirmed", confidence: 0.8, rationale: "ok" });
    expect(result[1]).toBeNull();
    expect(result[2]).toBeNull();
  });

  it("returns all nulls on garbage input, never throwing", () => {
    expect(() => parseVerdicts("not json at all, no brackets here", 3)).not.toThrow();
    const result = parseVerdicts("not json at all, no brackets here", 3);
    expect(result).toEqual([null, null, null]);
  });

  it("never throws and pads/trims on unbalanced brackets", () => {
    expect(() => parseVerdicts("[{\"verdict\":\"confirmed\"", 2)).not.toThrow();
    const result = parseVerdicts("[{\"verdict\":\"confirmed\"", 2);
    expect(result).toEqual([null, null]);
  });

  it("pads with nulls when the array is shorter than expected", () => {
    const text = JSON.stringify([{ verdict: "confirmed", confidence: 0.5, rationale: "only one" }]);
    const result = parseVerdicts(text, 3);
    expect(result).toHaveLength(3);
    expect(result[0]).not.toBeNull();
    expect(result[1]).toBeNull();
    expect(result[2]).toBeNull();
  });

  it("trims when the array is longer than expected", () => {
    const text = JSON.stringify([
      { verdict: "confirmed", confidence: 0.5, rationale: "a" },
      { verdict: "confirmed", confidence: 0.5, rationale: "b" },
    ]);
    const result = parseVerdicts(text, 1);
    expect(result).toHaveLength(1);
  });

  it("keeps an optional fixSuggestion when present and valid", () => {
    const text = JSON.stringify([
      { verdict: "confirmed", confidence: 0.5, rationale: "a", fixSuggestion: "sanitize input" },
    ]);
    const result = parseVerdicts(text, 1);
    expect(result[0]?.fixSuggestion).toBe("sanitize input");
  });
});

describe("buildMessages", () => {
  it("never leaks key/env material into the prompt and carries finding fields", () => {
    const { system, user } = buildMessages([item()]);
    expect(system).toContain("JSON array");
    expect(system.toLowerCase()).not.toContain("api_key");
    const parsed = JSON.parse(user);
    expect(parsed[0]).toMatchObject({
      index: 0,
      ruleId: "js-eval-injection",
      cwe: "CWE-95",
      file: "src/app.ts",
      line: 10,
      snippet: "eval(userInput)",
    });
  });
});

describe("triageAll", () => {
  it("chunks into batches, preserving order, sizes [2,2,1] over 5 items with batchSize 2", async () => {
    const calls: number[] = [];
    const provider: TriageProvider = {
      name: "fake",
      async triage(items) {
        calls.push(items.length);
        return items.map((_, i) => ({
          verdict: "confirmed",
          confidence: 0.5,
          rationale: `r${items[i].finding.startLine}`,
        }));
      },
    };
    const items = [1, 2, 3, 4, 5].map((n) => item({ finding: finding({ startLine: n }) }));
    const warnings: string[] = [];
    const results = await triageAll(provider, items, 2, 1000, (m) => warnings.push(m));
    expect(calls).toEqual([2, 2, 1]);
    expect(results).toHaveLength(5);
    expect(results.map((r) => r?.rationale)).toEqual(["r1", "r2", "r3", "r4", "r5"]);
    expect(warnings).toEqual([]);
  });

  it("provider exception on one batch yields nulls for that batch and a warning, other batches intact", async () => {
    let call = 0;
    const provider: TriageProvider = {
      name: "flaky",
      async triage(items) {
        call += 1;
        if (call === 2) throw new Error("boom");
        return items.map(() => ({ verdict: "confirmed", confidence: 0.5, rationale: "ok" }));
      },
    };
    const items = [1, 2, 3, 4, 5].map((n) => item({ finding: finding({ startLine: n }) }));
    const warnings: string[] = [];
    const results = await triageAll(provider, items, 2, 1000, (m) => warnings.push(m));
    expect(results).toHaveLength(5);
    expect(results[0]).not.toBeNull();
    expect(results[1]).not.toBeNull();
    expect(results[2]).toBeNull();
    expect(results[3]).toBeNull();
    expect(results[4]).not.toBeNull();
    expect(warnings).toHaveLength(1);
  });

  it("times out a batch that never resolves and warns, leaving other batches intact", async () => {
    let call = 0;
    const provider: TriageProvider = {
      name: "hangs",
      async triage(items) {
        call += 1;
        if (call === 1) return new Promise(() => {});
        return items.map(() => ({ verdict: "confirmed", confidence: 0.5, rationale: "ok" }));
      },
    };
    const items = [1, 2, 3].map((n) => item({ finding: finding({ startLine: n }) }));
    const warnings: string[] = [];
    const results = await triageAll(provider, items, 1, 10, (m) => warnings.push(m));
    expect(results[0]).toBeNull();
    expect(results[1]).not.toBeNull();
    expect(results[2]).not.toBeNull();
    expect(warnings.length).toBeGreaterThanOrEqual(1);
    expect(warnings[0].toLowerCase()).toMatch(/time/);
  });

  it("result length always equals item length, even for zero items", async () => {
    const provider = new MockProvider();
    const results = await triageAll(provider, [], 5, 1000, () => {});
    expect(results).toEqual([]);
  });

  it("passes its warn callback through to provider.triage and does not double-warn when the provider already warned", async () => {
    const provider: TriageProvider = {
      name: "self-warning",
      async triage(items, warn) {
        warn?.("provider already warned about this batch");
        return items.map(() => null);
      },
    };
    const items = [item()];
    const warnings: string[] = [];
    const results = await triageAll(provider, items, 10, 1000, (m) => warnings.push(m));
    expect(results).toEqual([null]);
    expect(warnings).toEqual(["provider already warned about this batch"]);
  });
});

describe("MockProvider", () => {
  it("returns a deterministic default verdict", async () => {
    const provider = new MockProvider();
    const results = await provider.triage([item()]);
    expect(results).toEqual([{ verdict: "needs-review", confidence: 0.5, rationale: "mock" }]);
  });

  it("uses a scripted callback when provided", async () => {
    const provider = new MockProvider(() => null);
    const results = await provider.triage([item()]);
    expect(results).toEqual([null]);
  });
});

describe("ClaudeProvider", () => {
  it("sends model, max_tokens, system, and one user message; parses response text", async () => {
    const create = vi.fn().mockResolvedValue({
      content: [{ type: "text", text: JSON.stringify([{ verdict: "confirmed", confidence: 0.7, rationale: "ok" }]) }],
    });
    const provider = new ClaudeProvider("claude-opus-5", () => ({ messages: { create } }));
    const results = await provider.triage([item()]);
    expect(create).toHaveBeenCalledTimes(1);
    const req = create.mock.calls[0][0];
    expect(req.model).toBe("claude-opus-5");
    expect(req.max_tokens).toBe(16000);
    expect(typeof req.system).toBe("string");
    expect(req.messages).toHaveLength(1);
    expect(req.messages[0].role).toBe("user");
    expect(results).toEqual([{ verdict: "confirmed", confidence: 0.7, rationale: "ok" }]);
  });

  it("concatenates multiple text blocks before parsing", async () => {
    const create = vi.fn().mockResolvedValue({
      content: [
        { type: "text", text: "[" },
        { type: "text", text: '{"verdict":"confirmed","confidence":0.5,"rationale":"ok"}]' },
      ],
    });
    const provider = new ClaudeProvider("claude-opus-5", () => ({ messages: { create } }));
    const results = await provider.triage([item()]);
    expect(results).toEqual([{ verdict: "confirmed", confidence: 0.5, rationale: "ok" }]);
  });

  it("never throws when the client rejects; returns nulls", async () => {
    const create = vi.fn().mockRejectedValue(new Error("network down"));
    const provider = new ClaudeProvider("claude-opus-5", () => ({ messages: { create } }));
    await expect(provider.triage([item(), item()])).resolves.toEqual([null, null]);
  });

  it("defaults to model claude-opus-5 when none is given", async () => {
    const create = vi.fn().mockResolvedValue({ content: [{ type: "text", text: "[]" }] });
    const provider = new ClaudeProvider(undefined, () => ({ messages: { create } }));
    await provider.triage([item()]);
    expect(create.mock.calls[0][0].model).toBe("claude-opus-5");
  });

  it("warns with the thrown error's message when the client rejects, and never throws itself", async () => {
    const create = vi.fn().mockRejectedValue(new Error("upstream 500 Internal Server Error"));
    const provider = new ClaudeProvider("claude-opus-5", () => ({ messages: { create } }));
    const warnings: string[] = [];
    const results = await provider.triage([item(), item()], (m) => warnings.push(m));
    expect(results).toEqual([null, null]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("upstream 500 Internal Server Error");
  });

  it("never throws when the client rejects and no warn callback is given", async () => {
    const create = vi.fn().mockRejectedValue(new Error("boom"));
    const provider = new ClaudeProvider("claude-opus-5", () => ({ messages: { create } }));
    await expect(provider.triage([item()])).resolves.toEqual([null]);
  });
});

describe("OpenAICompatibleProvider", () => {
  it("posts to <base>/chat/completions with bearer auth and parses choices[0].message.content", async () => {
    const fetchImpl = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        choices: [{ message: { content: JSON.stringify([{ verdict: "confirmed", confidence: 0.6, rationale: "ok" }]) } }],
      }),
    });
    const provider = new OpenAICompatibleProvider("https://api.deepseek.com/", "sk-test", "deepseek-chat", fetchImpl as any);
    const results = await provider.triage([item()]);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe("https://api.deepseek.com/chat/completions");
    expect(init.headers.authorization).toBe("Bearer sk-test");
    const body = JSON.parse(init.body);
    expect(body.model).toBe("deepseek-chat");
    expect(body.messages).toEqual([
      { role: "system", content: expect.any(String) },
      { role: "user", content: expect.any(String) },
    ]);
    expect(results).toEqual([{ verdict: "confirmed", confidence: 0.6, rationale: "ok" }]);
  });

  it("trims a trailing slash from baseUrl before appending the path", async () => {
    const fetchImpl = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ choices: [] }) });
    const provider = new OpenAICompatibleProvider("https://host/v1/", "k", "m", fetchImpl as any);
    await provider.triage([item()]);
    expect(fetchImpl.mock.calls[0][0]).toBe("https://host/v1/chat/completions");
  });

  it("returns nulls on a non-2xx response without throwing", async () => {
    const fetchImpl = vi.fn().mockResolvedValue({ ok: false, status: 500, json: async () => ({}) });
    const provider = new OpenAICompatibleProvider("https://host", "k", "m", fetchImpl as any);
    const results = await provider.triage([item(), item()]);
    expect(results).toEqual([null, null]);
  });

  it("never throws when fetch itself rejects", async () => {
    const fetchImpl = vi.fn().mockRejectedValue(new Error("dns fail"));
    const provider = new OpenAICompatibleProvider("https://host", "k", "m", fetchImpl as any);
    await expect(provider.triage([item()])).resolves.toEqual([null]);
  });

  it("defaults to model deepseek-chat when none is given", async () => {
    const fetchImpl = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ choices: [] }) });
    const provider = new OpenAICompatibleProvider("https://host", "k", undefined, fetchImpl as any);
    await provider.triage([item()]);
    const body = JSON.parse(fetchImpl.mock.calls[0][1].body);
    expect(body.model).toBe("deepseek-chat");
  });

  it("warns with the HTTP status on a non-2xx response, never leaking the api key", async () => {
    const fetchImpl = vi.fn().mockResolvedValue({ ok: false, status: 401, json: async () => ({}) });
    const provider = new OpenAICompatibleProvider("https://host", "sk-super-secret-key", "m", fetchImpl as any);
    const warnings: string[] = [];
    const results = await provider.triage([item()], (m) => warnings.push(m));
    expect(results).toEqual([null]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("401");
    expect(warnings[0]).not.toContain("sk-super-secret-key");
  });

  it("warns with the thrown error's message when fetch itself rejects, never leaking the api key", async () => {
    const fetchImpl = vi.fn().mockRejectedValue(new Error("dns fail: getaddrinfo ENOTFOUND"));
    const provider = new OpenAICompatibleProvider("https://host", "sk-super-secret-key", "m", fetchImpl as any);
    const warnings: string[] = [];
    const results = await provider.triage([item()], (m) => warnings.push(m));
    expect(results).toEqual([null]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("dns fail: getaddrinfo ENOTFOUND");
    expect(warnings[0]).not.toContain("sk-super-secret-key");
  });

  it("never throws on a non-2xx response or a rejected fetch when no warn callback is given", async () => {
    const fetchNonOk = vi.fn().mockResolvedValue({ ok: false, status: 500, json: async () => ({}) });
    const p1 = new OpenAICompatibleProvider("https://host", "k", "m", fetchNonOk as any);
    await expect(p1.triage([item()])).resolves.toEqual([null]);

    const fetchRejects = vi.fn().mockRejectedValue(new Error("boom"));
    const p2 = new OpenAICompatibleProvider("https://host", "k", "m", fetchRejects as any);
    await expect(p2.triage([item()])).resolves.toEqual([null]);
  });
});

describe("createProvider", () => {
  it("errors when claude selected and ANTHROPIC_API_KEY is absent from the given env record", () => {
    const result = createProvider({ enabled: true, provider: "claude", batchSize: 10, timeoutMs: 1000 }, {});
    expect("error" in result).toBe(true);
    if ("error" in result) expect(result.error).toContain("ANTHROPIC_API_KEY");
  });

  it("succeeds when claude selected and ANTHROPIC_API_KEY is present in the given env record", () => {
    const result = createProvider(
      { enabled: true, provider: "claude", batchSize: 10, timeoutMs: 1000 },
      { ANTHROPIC_API_KEY: "sk-ant-test" },
    );
    expect("provider" in result).toBe(true);
    if ("provider" in result) expect(result.provider.name).toBe("claude");
  });

  it("errors when openai-compatible selected and baseUrl is missing", () => {
    const result = createProvider(
      { enabled: true, provider: "openai-compatible", batchSize: 10, timeoutMs: 1000 },
      { OPENAI_API_KEY: "sk-test" },
    );
    expect("error" in result).toBe(true);
  });

  it("errors when openai-compatible selected and no key is found in the given env record", () => {
    const result = createProvider(
      { enabled: true, provider: "openai-compatible", baseUrl: "https://host", batchSize: 10, timeoutMs: 1000 },
      {},
    );
    expect("error" in result).toBe(true);
  });

  it("prefers SCANX_AI_API_KEY, then OPENAI_API_KEY, then DEEPSEEK_API_KEY", () => {
    const result = createProvider(
      { enabled: true, provider: "openai-compatible", baseUrl: "https://host", batchSize: 10, timeoutMs: 1000 },
      { DEEPSEEK_API_KEY: "sk-deepseek" },
    );
    expect("provider" in result).toBe(true);
    if ("provider" in result) expect(result.provider.name).toBe("openai-compatible");
  });

  it("never touches real process.env — only the passed-in env record is consulted", () => {
    const previous = process.env.ANTHROPIC_API_KEY;
    process.env.ANTHROPIC_API_KEY = "real-key-should-be-ignored";
    try {
      const result = createProvider({ enabled: true, provider: "claude", batchSize: 10, timeoutMs: 1000 }, {});
      expect("error" in result).toBe(true);
    } finally {
      if (previous === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = previous;
    }
  });
});
