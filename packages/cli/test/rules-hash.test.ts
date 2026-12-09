import { describe, expect, it } from "vitest";
import type { Rule } from "@scanx-sec/rules-engine";
import { rulesHash } from "@scanx-sec/cli";

const rule = (id: string, message: string, extra: Record<string, unknown> = {}) =>
  ({ id, severity: "high", languages: ["javascript"], message, pattern: "eval($X)", ...extra }) as unknown as Rule;

describe("rulesHash", () => {
  it("is null for no rules", () => {
    expect(rulesHash([])).toBeNull();
  });
  it("changes when a rule's content changes, even with the same ids", () => {
    expect(rulesHash([rule("a", "one"), rule("b", "two")])).not.toBe(rulesHash([rule("a", "one"), rule("b", "TWO")]));
    expect(rulesHash([rule("a", "one")])).not.toBe(rulesHash([rule("a", "one", { pattern: "exec($X)" })]));
  });
  it("does not depend on rule order or key order", () => {
    const a = rule("a", "one");
    const b = rule("b", "two");
    const bReordered = { message: "two", pattern: "eval($X)", languages: ["javascript"], severity: "high", id: "b" } as unknown as Rule;
    expect(rulesHash([a, b])).toBe(rulesHash([bReordered, a]));
  });
});
