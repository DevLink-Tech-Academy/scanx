import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { parseRuleFile, loadRuleFiles, effectiveTaint, substituteMetavars } from "@scanx-sec/rules-engine";

const GOOD_SINGLE = `
id: ts-no-eval
severity: high
languages: [typescript, javascript]
pattern: eval($X)
message: eval() executes arbitrary code
cwe: CWE-95
`;
const GOOD_PACK = `
extends-sources:
  languages: [typescript]
  sources:
    - pattern: req.query.$X
rules:
  - id: js.cmd-injection
    severity: critical
    languages: [typescript]
    message: user input reaches exec
    taint:
      sources: [{ pattern: req.body.$X }]
      sinks: [{ pattern: exec($DATA) }]
      sanitizers: [{ pattern: shellEscape($DATA) }]
`;

describe("parseRuleFile", () => {
  it("parses a single-rule file", () => {
    const { pack, errors } = parseRuleFile(GOOD_SINGLE, "a.yaml");
    expect(errors).toEqual([]);
    expect(pack!.rules).toHaveLength(1);
    expect(pack!.rules[0].id).toBe("ts-no-eval");
    expect(pack!.rules[0].pattern).toBe("eval($X)");
  });
  it("parses a multi-rule pack with extends-sources", () => {
    const { pack, errors } = parseRuleFile(GOOD_PACK, "p.yaml");
    expect(errors).toEqual([]);
    expect(pack!.extendsSources!.sources[0].pattern).toBe("req.query.$X");
    expect(pack!.rules[0].taint!.sinks[0].pattern).toBe("exec($DATA)");
  });
  it("reports schema violations without throwing", () => {
    const bad = "id: BAD ID\nseverity: enormous\nlanguages: [klingon]\npattern: x\ntaint: {sources: [], sinks: []}\n";
    const { errors } = parseRuleFile(bad, "bad.yaml");
    const msgs = errors.map((e) => e.message).join("\n");
    expect(errors.length).toBeGreaterThanOrEqual(4);
    expect(msgs).toMatch(/id/i);
    expect(msgs).toMatch(/severity/i);
    expect(msgs).toMatch(/language/i);
    expect(msgs).toMatch(/exactly one|both/i);   // pattern AND taint present
  });
  it("reports malformed yaml as a single file error", () => {
    const { pack, errors } = parseRuleFile("id: [unclosed", "oops.yaml");
    expect(pack).toBeNull();
    expect(errors).toHaveLength(1);
    expect(errors[0].file).toBe("oops.yaml");
  });
  it("never throws on null rule entries; reports them as lint errors", () => {
    const { pack, errors } = parseRuleFile("rules:\n  - ~\n  - 42\n", "n.yaml");
    expect(pack).not.toBeNull();
    expect(pack!.rules).toHaveLength(0);
    expect(errors.length).toBeGreaterThanOrEqual(1);
  });
  it("an extends-sources block with no valid source does not cover a sources-less rule (Plan 8 Task 8)", () => {
    const text = [
      "extends-sources:",
      "  languages: [typescript]",
      "  sources: []",
      "rules:",
      "  - id: t.x",
      "    severity: high",
      "    languages: [typescript]",
      "    message: m",
      "    taint:",
      "      sources: []",
      "      sinks:",
      "        - pattern: eval($DATA)",
    ].join("\n");
    const { errors } = parseRuleFile(text, "p.yaml");
    expect(errors.map((e) => e.message)).toEqual(expect.arrayContaining([
      expect.stringContaining("taint.sources must contain at least one pattern"),
    ]));
  });

  it("validates the context operators: a string or a non-empty list of patterns (Plan 9 Task 1)", () => {
    const rule = (extra: string) => ["rules:", "  - id: t.x", "    severity: low", "    languages: [javascript]", "    message: m", "    pattern: eval($X)", extra].join("\n");
    const ok = parseRuleFile(rule("    pattern-not-inside: \"if ($C) { ...; }\"\n    function-contains: [\"a($X)\", \"b($X)\"]"), "p.yaml");
    expect(ok.errors).toEqual([]);
    expect(ok.pack!.rules[0]!["pattern-not-inside"]).toEqual(["if ($C) { ...; }"]);
    expect(ok.pack!.rules[0]!["function-contains"]).toEqual(["a($X)", "b($X)"]);
    for (const bad of ["    pattern-inside: []", "    function-not-contains: 3", "    pattern-inside: [\"\"]"]) {
      expect(parseRuleFile(rule(bad), "p.yaml").errors.map((e) => e.message).join()).toMatch(/pattern-inside|function-not-contains/);
    }
  });

  it("accepts an extends-sources-only file with zero errors", () => {
    const text = "extends-sources:\n  languages: [typescript]\n  sources:\n    - pattern: req.query.$X\n";
    const { pack, errors } = parseRuleFile(text, "sources-only.yaml");
    expect(errors).toEqual([]);
    expect(pack!.rules).toHaveLength(0);
    expect(pack!.extendsSources!.sources).toHaveLength(1);
  });
});

const CONSTRAINED = `
id: t.constrained
severity: high
languages: [typescript]
message: m
pattern: setTimeout($F, ...)
pattern-not: setTimeout(() => 1, ...)
constraints:
  - { metavar: F, matches: "^[\\"'\`]" }
  - { metavar: F, is-not-literal: false }
in-function: "^handle"
`;

describe("constraint operators", () => {
  it("parses constraint operators", () => {
    const { pack, errors } = parseRuleFile(CONSTRAINED, "c.yaml");
    expect(errors).toEqual([]);
    const r = pack!.rules[0];
    expect(r["pattern-not"]).toBe("setTimeout(() => 1, ...)");
    expect(r.constraints).toHaveLength(2);
    expect(r.constraints![0].matches).toBe("^[\"'`]");
    expect(r["in-function"]).toBe("^handle");
  });

  it("hard-errors on an uncompilable constraint regex and empty metavar", () => {
    const bad = 'id: t.bad\nseverity: high\nlanguages: [typescript]\nmessage: m\npattern: f($X)\nconstraints:\n  - { metavar: "", matches: "[unclosed" }\nin-function: "[also-unclosed"\n';
    const { errors } = parseRuleFile(bad, "b.yaml");
    const msgs = errors.filter((e) => e.level !== "warning").map((e) => e.message).join("\n");
    expect(msgs).toMatch(/metavar/i);
    expect(msgs).toMatch(/regex|regular expression/i);
    expect(msgs).toMatch(/in-function/i);
  });

  it("warns (not errors) when a constraint names a metavar absent from the pattern", () => {
    const y = "id: t.mv\nseverity: high\nlanguages: [typescript]\nmessage: m\npattern: f($X)\nconstraints:\n  - { metavar: Y, matches: \"a\" }\n";
    const { pack, errors } = parseRuleFile(y, "w.yaml");
    expect(pack!.rules).toHaveLength(1);                       // still loads
    expect(errors.some((e) => e.level === "warning" && /\$Y/.test(e.message))).toBe(true);
  });

  it("warns when a taint-rule constraint metavar appears only in sources, not any sink", () => {
    const y = [
      "id: t.sink-only",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: req.query.$X }]",
      "  sinks: [{ pattern: sink($DATA) }]",
      "constraints:",
      '  - { metavar: X, matches: "a" }',
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "sink-only.yaml");
    expect(pack!.rules).toHaveLength(1); // still loads (warning-level)
    const warning = errors.find((e) => e.level === "warning" && /\$X/.test(e.message));
    expect(warning).toBeDefined();
    expect(warning!.message).toMatch(/sink/i);
  });

  it("does not warn when a taint-rule constraint metavar appears in a sink pattern", () => {
    const y = [
      "id: t.sink-ok",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: req.query.$X }]",
      "  sinks: [{ pattern: sink($DATA) }]",
      "constraints:",
      '  - { metavar: DATA, matches: "a" }',
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "sink-ok.yaml");
    expect(pack!.rules).toHaveLength(1);
    expect(errors.some((e) => e.level === "warning" && /\$DATA/.test(e.message))).toBe(false);
  });

  it("does not warn for a sanitizer-only constraint metavar (final review I8a)", () => {
    const y = [
      "id: t.san-only",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: req.query.$X }]",
      "  sinks: [{ pattern: sink($DATA) }]",
      "  sanitizers: [{ pattern: $ESC($V) }]",
      "constraints:",
      '  - { metavar: ESC, matches: "^escape" }',
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "san-only.yaml");
    expect(pack!.rules).toHaveLength(1);
    expect(errors.some((e) => e.level === "warning" && /\$ESC/.test(e.message))).toBe(false);
  });

  it("warns on context operators on a taint source / sanitizer clause, which the engine never applies — the rule still loads (depth phase 2)", () => {
    const y = [
      "id: t.clause-ctx",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: req.query.$X, pattern-inside: 'function $F(...) { ... }' }]",
      "  sinks: [{ pattern: sink($DATA), function-not-contains: [json($Y)] }]",
      "  sanitizers: [{ pattern: esc($V), file-contains: [x()] }]",
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "clause-ctx.yaml");
    // A user rule that loaded before the lint existed must not vanish: the dead operator is reported, not fatal.
    expect(pack!.rules).toHaveLength(1);
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    const msgs = errors.filter((e) => e.level === "warning").map((e) => e.message);
    expect(msgs.some((m) => /taint\.sources.*pattern-inside/.test(m))).toBe(true);
    expect(msgs.some((m) => /taint\.sanitizers.*file-contains/.test(m))).toBe(true);
    // A sink entry's context operators are applied to that sink alone (depth phase 3 fix pass).
    expect(msgs.some((m) => /taint\.sinks/.test(m))).toBe(false);
    expect(pack!.rules[0]!.taint!.sinks[0]!["function-not-contains"]).toEqual(["json($Y)"]);
  });

  it("validates a sink entry's context operators like a rule's", () => {
    const y = [
      "id: t.sink-ctx",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: req.query.$X }]",
      "  sinks: [{ pattern: sink($DATA), file-contains: [] }]",
    ].join("\n");
    expect(parseRuleFile(y, "sink-ctx.yaml").errors.map((e) => e.message).join()).toMatch(/file-contains/);
  });

  it("the built-in packs put no context operator on a taint source / sanitizer clause (their own packs stay clean of the dead-operator warning)", async () => {
    const packs = ["typescript", "java", "kotlin", "python", "go", "php", "csharp", "iac"];
    const offenders: string[] = [];
    for (const p of packs) {
      const file = `packages/rules/${p}/base.yaml`;
      const text = await readFile(new URL(`../../rules/${p}/base.yaml`, import.meta.url), "utf8");
      const { errors } = parseRuleFile(text, file);
      for (const e of errors) if (/is not applied per clause/.test(e.message)) offenders.push(`${e.ruleId}: ${e.message}`);
    }
    expect(offenders).toEqual([]);
  });

  it("still warns for a taint-rule constraint metavar that appears in no pattern at all", () => {
    const y = [
      "id: t.nowhere",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: req.query.$X }]",
      "  sinks: [{ pattern: sink($DATA) }]",
      "  sanitizers: [{ pattern: $ESC($V) }]",
      "constraints:",
      '  - { metavar: NOPE, matches: "a" }',
    ].join("\n");
    const { errors } = parseRuleFile(y, "nowhere.yaml");
    expect(errors.some((e) => e.level === "warning" && /\$NOPE/.test(e.message))).toBe(true);
  });

  it("accepts pattern-not inside taint clauses", () => {
    const y = 'id: t.tn\nseverity: high\nlanguages: [typescript]\nmessage: m\ntaint:\n  sources: [{ pattern: "req.query.$X" }]\n  sinks: [{ pattern: "send($DATA)", pattern-not: "send(\\"literal\\")" }]\n';
    const { pack, errors } = parseRuleFile(y, "t.yaml");
    expect(errors).toEqual([]);
    expect(pack!.rules[0].taint!.sinks[0]["pattern-not"]).toBe('send("literal")');
  });
});

describe("php metavar-collision lint (spec §5)", () => {
  it("substituteMetavars leaves $_GET untouched (starts with _, not [A-Z]) but rewrites $X", () => {
    // The load-bearing accident that makes php superglobals expressible at
    // all: the metavar regex requires an uppercase LETTER first, and `_GET`
    // starts with `_`.
    expect(substituteMetavars("$_GET[$X]")).toBe("$_GET[__SCANX_MV_X__]");
  });

  it("warns exactly once for a php-only taint rule whose sink pattern contains a metavar", () => {
    const y = [
      "id: php.cmd-injection",
      "severity: critical",
      "languages: [php]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: \"$_GET[$X]\" }]",
      "  sinks: [{ pattern: \"system($DATA)\" }]",
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "php.yaml");
    expect(pack!.rules).toHaveLength(1); // still loads
    const mvWarnings = errors.filter((e) => e.level === "warning" && /metavariable syntax/.test(e.message));
    expect(mvWarnings).toHaveLength(1);
    expect(mvWarnings[0].message).toBe(
      "php rule uses metavariable syntax $NAME; a literal PHP variable named $NAME cannot be expressed (docs: metavariables)",
    );
  });

  it("warns exactly once (not once per token) when several clauses each contain a metavar", () => {
    const y = [
      "id: php.multi",
      "severity: high",
      "languages: [php]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: \"$_GET[$X]\" }, { pattern: \"$_POST[$X]\" }]",
      "  sinks: [{ pattern: \"system($DATA)\" }, { pattern: \"exec($DATA)\" }]",
    ].join("\n");
    const { errors } = parseRuleFile(y, "php-multi.yaml");
    const mvWarnings = errors.filter((e) => e.level === "warning" && /metavariable syntax/.test(e.message));
    expect(mvWarnings).toHaveLength(1);
  });

  it("does not warn for a plain-pattern php-only rule with no metavar in its pattern text", () => {
    const y = "id: php.md5\nseverity: medium\nlanguages: [php]\nmessage: m\npattern: hash('md5', 'x')\n";
    const { errors } = parseRuleFile(y, "php-md5.yaml");
    expect(errors.some((e) => /metavariable syntax/.test(e.message))).toBe(false);
  });

  it("does not warn for a multi-language rule that happens to include php", () => {
    const y = [
      "id: multi.lang",
      "severity: high",
      "languages: [php, typescript]",
      "message: m",
      "pattern: eval($X)",
    ].join("\n");
    const { errors } = parseRuleFile(y, "multi.yaml");
    expect(errors.some((e) => /metavariable syntax/.test(e.message))).toBe(false);
  });

  it("does not warn for a php-only rule whose only metavar-looking token is a superglobal ($_GET)", () => {
    const y = [
      "id: php.only-superglobal",
      "severity: high",
      "languages: [php]",
      "message: m",
      "pattern: \"$_GET\"",
    ].join("\n");
    const { errors } = parseRuleFile(y, "php-sg.yaml");
    expect(errors.some((e) => /metavariable syntax/.test(e.message))).toBe(false);
  });
});

describe("metavar-collision lint generalizes to kotlin (I3, declarative metavarSigilCollides flag)", () => {
  it("warns exactly once for a kotlin-only rule whose sink pattern contains $DATA", () => {
    // Mirrors the php test above byte-for-byte in shape, proving the lint now
    // routes through getLanguageSupport(...).metavarSigilCollides (set true
    // on both php.ts and kotlin.ts) instead of a hardcoded `languages[0] ===
    // "php"` check.
    const y = [
      "id: kt.cmd-injection-test",
      "severity: critical",
      "languages: [kotlin]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: \"intent.getStringExtra($X)\" }]",
      "  sinks: [{ pattern: \"Runtime.getRuntime().exec($DATA)\" }]",
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "kt.yaml");
    expect(pack!.rules).toHaveLength(1); // still loads
    const mvWarnings = errors.filter((e) => e.level === "warning" && /metavariable syntax/.test(e.message));
    expect(mvWarnings).toHaveLength(1);
    expect(mvWarnings[0].message).toBe(
      "kotlin rule uses metavariable syntax $NAME; a literal KOTLIN variable named $NAME cannot be expressed (docs: metavariables)",
    );
  });

  it("warns exactly once for a user ruby-only rule ($UPPERCASE globals collide)", () => {
    const y = [
      "id: rb.cmd-injection-test",
      "severity: critical",
      "languages: [ruby]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: \"params\" }]",
      "  sinks: [{ pattern: \"system($DATA)\" }]",
    ].join("\n");
    const { pack, errors } = parseRuleFile(y, "rb.yaml");
    expect(pack!.rules).toHaveLength(1);
    const mvWarnings = errors.filter((e) => e.level === "warning" && /metavariable syntax/.test(e.message));
    expect(mvWarnings).toHaveLength(1);
    expect(mvWarnings[0].message).toBe(
      "ruby rule uses metavariable syntax $NAME; a literal RUBY variable named $NAME cannot be expressed (docs: metavariables)",
    );
  });

  it("does not warn for a language with no metavarSigilCollides flag (typescript)", () => {
    const y = [
      "id: ts.sink-test",
      "severity: high",
      "languages: [typescript]",
      "message: m",
      "taint:",
      "  sources: [{ pattern: \"req.query.$X\" }]",
      "  sinks: [{ pattern: \"exec($DATA)\" }]",
    ].join("\n");
    const { errors } = parseRuleFile(y, "ts.yaml");
    expect(errors.some((e) => /metavariable syntax/.test(e.message))).toBe(false);
  });
});

describe("param-annotation source clauses (W3a)", () => {
  const rule = (lines: string[]) => lines.join("\n");

  it("accepts a param-annotation clause inside taint.sources, alongside pattern clauses", () => {
    const y = rule([
      "id: java.sqli-test",
      "severity: critical",
      "languages: [java]",
      "message: m",
      "taint:",
      "  sources:",
      '    - { pattern: "request.getParameter($X)" }',
      '    - { param-annotation: RequestParam }',
      '    - { param-annotation: PathVariable }',
      "  sinks:",
      '    - { pattern: "$STMT.executeQuery($DATA)" }',
    ]);
    const { pack, errors } = parseRuleFile(y, "pa.yaml");
    expect(errors).toEqual([]);
    const t = pack!.rules[0].taint!;
    // The YAML `sources` list is HETEROGENEOUS; the loader partitions it, so
    // every downstream pattern consumer still sees pattern clauses only.
    expect(t.sources.map((s) => s.pattern)).toEqual(["request.getParameter($X)"]);
    expect(t.paramAnnotations).toEqual(["RequestParam", "PathVariable"]);
  });

  it("accepts a taint rule whose ONLY sources are param-annotation clauses", () => {
    const y = rule([
      "id: java.only-annotated",
      "severity: high",
      "languages: [java]",
      "message: m",
      "taint:",
      "  sources: [{ param-annotation: RequestHeader }]",
      '  sinks: [{ pattern: "$STMT.execute($DATA)" }]',
    ]);
    const { pack, errors } = parseRuleFile(y, "only.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    expect(pack!.rules).toHaveLength(1);
    expect(pack!.rules[0].taint!.paramAnnotations).toEqual(["RequestHeader"]);
  });

  it("hard-errors on a param-annotation clause in sinks or sanitizers", () => {
    const lists: Record<string, string[]> = {
      sinks: ['  sinks: [{ pattern: "$STMT.execute($DATA)" }, { param-annotation: RequestParam }]'],
      sanitizers: [
        '  sinks: [{ pattern: "$STMT.execute($DATA)" }]',
        "  sanitizers: [{ param-annotation: RequestParam }]",
      ],
    };
    for (const where of ["sinks", "sanitizers"]) {
      const y = rule([
        `id: java.bad-${where}`,
        "severity: high",
        "languages: [java]",
        "message: m",
        "taint:",
        '  sources: [{ pattern: "request.getParameter($X)" }]',
        ...lists[where],
      ]);
      const { pack, errors } = parseRuleFile(y, `${where}.yaml`);
      expect(pack!.rules, `${where} must drop the rule`).toHaveLength(0);
      const hard = errors.filter((e) => e.level !== "warning").map((e) => e.message).join("\n");
      expect(hard).toMatch(/param-annotation/);
      expect(hard).toMatch(new RegExp(where));
    }
  });

  it("hard-errors on a rule-level param-annotation key (pattern rule or taint rule)", () => {
    const patternRule = rule([
      "id: java.pattern-pa",
      "severity: high",
      "languages: [java]",
      "message: m",
      "pattern: 'f($X)'",
      "param-annotation: RequestParam",
    ]);
    const { pack, errors } = parseRuleFile(patternRule, "pattern-pa.yaml");
    expect(pack!.rules).toHaveLength(0);
    expect(errors.some((e) => e.level !== "warning" && /param-annotation/.test(e.message))).toBe(true);
  });

  it("hard-errors on a param-annotation clause in extends-sources (not a silent no-op)", () => {
    const y = "extends-sources:\n  languages: [java]\n  sources:\n    - { param-annotation: RequestParam }\n";
    const { pack, errors } = parseRuleFile(y, "ext.yaml");
    expect(pack!.extendsSources).toBeUndefined();
    expect(errors.some((e) => e.level !== "warning" && /param-annotation/.test(e.message))).toBe(true);
  });

  it("hard-errors on an empty or non-string annotation name", () => {
    const y = rule([
      "id: java.empty-pa",
      "severity: high",
      "languages: [java]",
      "message: m",
      "taint:",
      "  sources: [{ param-annotation: '' }, { param-annotation: 7 }]",
      '  sinks: [{ pattern: "$STMT.execute($DATA)" }]',
    ]);
    const { pack, errors } = parseRuleFile(y, "empty.yaml");
    expect(pack!.rules).toHaveLength(0);
    expect(errors.filter((e) => e.level !== "warning").length).toBeGreaterThanOrEqual(2);
  });

  it("warns (rule still loads) for a package-qualified annotation name — matching is name-based", () => {
    const y = rule([
      "id: java.qualified-pa",
      "severity: high",
      "languages: [java]",
      "message: m",
      "taint:",
      "  sources: [{ param-annotation: org.springframework.web.bind.annotation.RequestParam }]",
      '  sinks: [{ pattern: "$STMT.execute($DATA)" }]',
    ]);
    const { pack, errors } = parseRuleFile(y, "qualified.yaml");
    expect(pack!.rules).toHaveLength(1);
    expect(errors.some((e) => e.level === "warning" && /bare annotation name/i.test(e.message))).toBe(true);
  });

  it("warns (rule still loads) for a sigil-prefixed annotation name — matching is name-based", () => {
    // `@RequestParam` is how the annotation is WRITTEN at the use site, but the
    // engine compares against the annotation's own name leaf, which carries no
    // sigil — so this loads and can never match, exactly like the
    // package-qualified spelling above.
    const y = rule([
      "id: java.sigil-pa",
      "severity: high",
      "languages: [java]",
      "message: m",
      "taint:",
      '  sources: [{ param-annotation: "@RequestParam" }]',
      '  sinks: [{ pattern: "$STMT.execute($DATA)" }]',
    ]);
    const { pack, errors } = parseRuleFile(y, "sigil.yaml");
    expect(pack!.rules).toHaveLength(1);
    expect(pack!.rules[0].taint!.paramAnnotations).toEqual(["@RequestParam"]);
    const notes = errors.filter((e) => e.level === "warning" && /sigil/i.test(e.message));
    expect(notes).toHaveLength(1);
    expect(notes[0].message).toMatch(/drop the leading @/);
  });

  it("warns (rule still loads, other languages unaffected) when a language's executor declares no paramAnnotationSpec", () => {
    // RULING: warn at load, never hard-error. A hard error would drop the rule
    // for EVERY language it lists, including the ones that do support the
    // clause; the clause is simply inert where no executor declares the shape.
    const y = rule([
      "id: multi.pa",
      "severity: high",
      "languages: [java, python]",
      "message: m",
      "taint:",
      "  sources: [{ param-annotation: RequestParam }]",
      '  sinks: [{ pattern: "os.system($DATA)" }]',
    ]);
    const { pack, errors } = parseRuleFile(y, "multi-pa.yaml");
    expect(pack!.rules).toHaveLength(1);
    const notes = errors.filter((e) => e.level === "warning" && /param-annotation/.test(e.message));
    expect(notes).toHaveLength(1); // python only — java declares the spec
    expect(notes[0].message).toMatch(/python/);
  });

  it("lets a pack rule leave taint.sources empty when the SAME pack's extends-sources covers all its languages", () => {
    const pack = [
      "extends-sources:",
      "  languages: [typescript, javascript]",
      "  sources: [{ pattern: req.query.$X }]",
      "rules:",
      "  - id: js.inherits",
      "    severity: high",
      "    languages: [typescript, javascript]",
      "    message: m",
      "    taint:",
      "      sources: []",
      '      sinks: [{ pattern: "exec($DATA)" }]',
    ].join("\n");
    const { rules, errors, extraSources } = loadRuleFiles([{ file: "p.yaml", text: pack }]);
    expect(errors).toEqual([]);
    expect(effectiveTaint(rules[0]!, extraSources, "javascript").sources.map((s) => s.pattern)).toEqual(["req.query.$X"]);
    // a language the pack's shared set does NOT cover leaves the rule sourceless: error
    const uncovered = pack.replace("    languages: [typescript, javascript]", "    languages: [typescript, python]");
    expect(parseRuleFile(uncovered, "u.yaml").errors.map((e) => e.message).join("\n"))
      .toMatch(/taint\.sources must contain at least one pattern/);
  });

  it("inherit-sources: false keeps the pack's shared sources out of a rule with its own", () => {
    const pack = [
      "extends-sources:",
      "  languages: [typescript]",
      "  sources: [{ pattern: req.query.$X }]",
      "rules:",
      "  - id: js.own-sources",
      "    severity: high",
      "    languages: [typescript]",
      "    message: m",
      "    inherit-sources: false",
      "    taint:",
      "      sources: [{ pattern: entry.path }]",
      '      sinks: [{ pattern: "writeFile($DATA)" }]',
    ].join("\n");
    const { rules, errors, extraSources } = loadRuleFiles([{ file: "p.yaml", text: pack }]);
    expect(errors).toEqual([]);
    expect(effectiveTaint(rules[0]!, extraSources, "typescript").sources.map((s) => s.pattern)).toEqual(["entry.path"]);
    // opting out with no sources of its own is a sourceless rule: error
    const empty = pack.replace("sources: [{ pattern: entry.path }]", "sources: []");
    expect(parseRuleFile(empty, "e.yaml").errors.map((e) => e.message).join("\n"))
      .toMatch(/taint\.sources must contain at least one pattern/);
    // non-boolean value is a schema error
    const bad = pack.replace("inherit-sources: false", "inherit-sources: nope");
    expect(parseRuleFile(bad, "b.yaml").errors.map((e) => e.message).join("\n")).toMatch(/inherit-sources/);
  });

  it("pattern-either: exactly one of pattern / pattern-either / taint, non-empty, entries validated", () => {
    const base = ["id: t.either", "severity: low", "languages: [javascript]", "message: m"];
    const ok = parseRuleFile([...base, "pattern-either:", '  - { pattern: "md5($X)" }', '  - { pattern: "sha1($X)", pattern-not: "sha1(safe)" }'].join("\n"), "a.yaml");
    expect(ok.errors).toEqual([]);
    expect(ok.pack!.rules[0]!["pattern-either"]).toEqual([{ pattern: "md5($X)" }, { pattern: "sha1($X)", "pattern-not": "sha1(safe)" }]);
    const both = parseRuleFile([...base, 'pattern: "md5($X)"', "pattern-either:", '  - { pattern: "sha1($X)" }'].join("\n"), "b.yaml");
    expect(both.errors.map((e) => e.message).join("\n")).toMatch(/exactly one of 'pattern', 'pattern-either', 'taint', 'route', 'keypath' or 'view'/);
    const empty = parseRuleFile([...base, "pattern-either: []"].join("\n"), "c.yaml");
    expect(empty.errors.map((e) => e.message).join("\n")).toMatch(/pattern-either must be a non-empty list/);
    const badEntry = parseRuleFile([...base, "pattern-either:", "  - { nope: 1 }"].join("\n"), "d.yaml");
    expect(badEntry.errors.map((e) => e.message).join("\n")).toMatch(/pattern-either entry/);
  });

  it("effectiveTaint carries paramAnnotations through the extends-sources merge", () => {
    const y = rule([
      "id: java.merge-pa",
      "severity: high",
      "languages: [java]",
      "message: m",
      "taint:",
      "  sources: [{ param-annotation: RequestParam }]",
      '  sinks: [{ pattern: "$STMT.execute($DATA)" }]',
    ]);
    const { rules, extraSources } = loadRuleFiles([{ file: "m.yaml", text: y }]);
    const merged = effectiveTaint(rules[0], extraSources, "java");
    expect(merged.paramAnnotations).toEqual(["RequestParam"]);
  });
});

describe("no-hardcoding ratchet (loader.ts)", () => {
  it("quotes no snake_case grammar node-type literal in loader.ts", async () => {
    const src = await readFile(new URL("../src/loader.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
  });

  it("quotes none of Ruby's single-word node types (spec §9.3)", async () => {
    const src = await readFile(new URL("../src/loader.ts", import.meta.url), "utf8");
    // mostly single words, which the snake_case scan above cannot see
    for (const t of [
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"]) {
        // the one documented exception (spec §9.3): `typeof x === "string"`
        if (`${q}${t}${q}` === '"string"') continue;
        expect(src, `loader.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
  });

  it("does not gate the metavar-collision lint (or any other rule) on a hardcoded single language id", async () => {
    const src = await readFile(new URL("../src/loader.ts", import.meta.url), "utf8");
    // The exact defect I3 fixed: `languages[0] === "php"` used to gate the
    // metavar-collision lint. The fix routes through
    // getLanguageSupport(...).metavarSigilCollides — a fact declared per
    // executor (php.ts / kotlin.ts), never a literal in the engine.
    expect(src).not.toMatch(/languages\s*\[\s*0\s*\]\s*===\s*["'`]/);
    expect(src).toContain("getLanguageSupport");
    expect(src).toContain("metavarSigilCollides");
  });
});

describe("loadRuleFiles + effectiveTaint", () => {
  it("aggregates rules, errors, and merged extra sources", () => {
    const out = loadRuleFiles([
      { file: "a.yaml", text: GOOD_SINGLE },
      { file: "p.yaml", text: GOOD_PACK },
      { file: "bad.yaml", text: "message: no id\n" },
    ]);
    expect(out.rules.map((r) => r.id).sort()).toEqual(["js.cmd-injection", "ts-no-eval"]);
    expect(out.errors.length).toBeGreaterThan(0);
    expect(out.extraSources.get("typescript")![0].pattern).toBe("req.query.$X");
    const taint = effectiveTaint(out.rules.find((r) => r.id === "js.cmd-injection")!, out.extraSources, "typescript");
    expect(taint.sources.map((s) => s.pattern)).toEqual(["req.body.$X", "req.query.$X"]);
    expect(taint.sinks).toHaveLength(1);
  });
});

describe("rule group (root-cause groups)", () => {
  const base = "id: t.x\nseverity: low\nlanguages: [javascript]\nmessage: m\npattern: foo()\n";
  it("accepts { by, title } and carries it on the rule", () => {
    const r = parseRuleFile(base + "group:\n  by: project\n  title: No global guard\n", "a.yaml");
    expect(r.errors).toEqual([]);
    expect(r.pack!.rules[0]!.group).toEqual({ by: "project", title: "No global guard" });
  });
  it("rejects a non-object group, an unknown by, and a missing or empty title", () => {
    expect(parseRuleFile(base + "group: project\n", "a.yaml").errors.length).toBeGreaterThan(0);
    expect(parseRuleFile(base + "group:\n  by: repo\n  title: t\n", "a.yaml").errors.length).toBeGreaterThan(0);
    expect(parseRuleFile(base + "group:\n  by: file\n", "a.yaml").errors.length).toBeGreaterThan(0);
    expect(parseRuleFile(base + "group:\n  by: file\n  title: ' '\n", "a.yaml").errors.length).toBeGreaterThan(0);
  });
  it("rejects unknown group keys and multi-line titles (depth phase 0 minor)", () => {
    expect(parseRuleFile(base + "group:\n  by: file\n  title: t\n  scope: x\n", "a.yaml").errors.map((e) => e.message).join()).toMatch(/unknown key scope/);
    expect(parseRuleFile(base + "group:\n  by: file\n  title: \"a\\nb\"\n", "a.yaml").errors.length).toBeGreaterThan(0);
  });
});

describe("view languages (razor views Task 1)", () => {
  it("accepts a rule whose languages name the view languages", () => {
    const { pack, errors } = parseRuleFile("id: v.one\nseverity: low\nlanguages: [razor, aspx]\nmessage: m\npattern: foo()\n", "v.yaml");
    expect(errors).toEqual([]);
    expect(pack!.rules[0]!.languages).toEqual(["razor", "aspx"]);
  });
});
