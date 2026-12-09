import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "@scanx-sec/core";
import { loadRuleFiles } from "@scanx-sec/rules-engine";
import { SastAnalyzer } from "@scanx-sec/sast";

/**
 * FP tuning Phase 2 review probes: every finding the Phase 1 build reports on these
 * small projects (a true positive by construction) must still be reported — call
 * summaries, guards, lookups and receiver narrowing may only remove what they can prove
 * clean. `c*` probes are controls.
 */
const DIR = fileURLToPath(new URL("./fp-probes/", import.meta.url));
const PACK = fileURLToPath(new URL("../../rules/java/base.yaml", import.meta.url));
const { rules, extraSources } = loadRuleFiles([{ file: PACK, text: readFileSync(PACK, "utf8") }]);

/** probe -> findings (rule@file:line) it must report; [] = must report none. */
const MUST: Record<string, string[]> = {
  c01_no_plus_assign: ["sql-injection@C.java:8"],
  c02_explicit_static: ["sql-injection@SqlUtil.java:3"],
  c03_named_impl: ["sql-injection@Impl.java:2"],
  c04_iface_no_impl: ["sql-injection@C.java:8"],
  c05_library_recv: ["sql-injection@C.java:8"],
  c06_rounds1: ["sql-injection@C.java:10"],
  c07_guard_other_branch: ["sql-injection@C.java:8", "sql-injection@C.java:9", "sql-injection@C.java:10", "sql-injection@C.java:11"],
  c09_cycle_xfile: ["sql-injection@C.java:8"],
  p01_plus_assign: ["sql-injection@C.java:8"],
  p02_builder_arg: ["sql-injection@C.java:9"],
  p03_fluent_field_xfile: ["sql-injection@C.java:7"],
  p04_this_field_return: ["sql-injection@C.java:9"],
  p05_array_elem: ["sql-injection@C.java:8"],
  p06_loop_carried: ["sql-injection@C.java:8"],
  p07_lambda_supplier: ["sql-injection@C.java:8"],
  p08_varargs: ["sql-injection@C.java:8"],
  p09_comment_arg: ["sql-injection@C.java:8"],
  p10_alias: ["sql-injection@C.java:8"],
  p11_template_override: ["sql-injection@C.java:8"],
  p12_formats: [16, 17, 18, 19, 20, 21, 22, 23].map((l) => `sql-injection@C.java:${l}`),
  p13_lookup_name_helper: ["sql-injection@C.java:8"],
  p14_mutable_const: ["sql-injection@C.java:9"],
  p15_printable_pattern: ["sql-injection@C.java:7", "sql-injection@C.java:8"],
  p16_ssrf_charclass: ["ssrf@C.java:7"],
  p17_egress_logonly: ["ssrf@C.java:8"],
  p18_guard_early_return: ["sql-injection@C.java:8"],
  p19_guard_catch_return: ["sql-injection@C.java:8"],
  p20_custom_valueof: ["sql-injection@C.java:8"],
  p21_anon_impl: ["sql-injection@Wiring.java:2"],
  p22_static_import: ["sql-injection@SqlUtil.java:3"],
  p23_inner_calls_outer: ["sql-injection@C.java:7"],
  p24_lambda_param_field_type: ["sql-injection@Bar.java:2"],
  p25_sibling_block_types: ["sql-injection@Bar.java:2"],
};
/** probe -> rules it must NOT report (a proven guard). */
const NONE: Record<string, string[]> = { c08_inline_good_guard: ["sql-injection"] };

async function scan(probe: string): Promise<string[]> {
  const root = join(DIR, probe);
  const files = readdirSync(root).filter((f) => f.endsWith(".java"));
  const config = loadConfig(root);
  const findings = await new SastAnalyzer({ rules, extraSources, ...config.sast }).run(
    { rootDir: root, files },
    { config, warn: () => {}, reportSkip: () => {} },
  );
  return findings.map((f) => `${f.ruleId.replace(/^java\./, "")}@${f.file}:${f.startLine}`);
}

describe("sast.taintGuards", () => {
  it("warns about a category no loaded rule has", async () => {
    const root = join(DIR, "c08_inline_good_guard");
    const warnings: string[] = [];
    const config = loadConfig(root);
    await new SastAnalyzer({ rules, extraSources, ...config.sast, taintGuards: { ssrf: ["vet"], srf: ["vet"] } }).run(
      { rootDir: root, files: ["C.java"] }, { config, warn: (m) => warnings.push(m), reportSkip: () => {} },
    );
    expect(warnings.filter((w) => w.startsWith("sast.taintGuards"))).toEqual([expect.stringContaining("sast.taintGuards.srf")]);
  });
});

describe("FP tuning Phase 2 review probes: phase 1's true positives survive", () => {
  for (const [probe, must] of Object.entries(MUST)) {
    it(probe, async () => {
      const got = await scan(probe);
      for (const m of must) expect(got, `${probe} must report ${m}`).toContain(m);
    });
  }
  for (const [probe, rulesNone] of Object.entries(NONE)) {
    it(`${probe} (a proven guard clears)`, async () => {
      const got = await scan(probe);
      for (const r of rulesNone) expect(got.filter((g) => g.startsWith(`${r}@`))).toEqual([]);
    });
  }
});
