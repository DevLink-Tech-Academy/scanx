import { describe, it, expect } from "vitest";
import {
  compareFingerprintBaseline,
  diffExpected,
  diffFingerprints,
  FINGERPRINT_DIFF_LIMIT,
  fingerprintSnapshot,
  parseLiveArgs,
  partitionBySubset,
  scoreAgainstCsv,
} from "../src/live-validate-core.js";
import type { LiveFinding, LiveExpectedEntry } from "../src/live-validate-core.js";

const EXPECTED: LiveExpectedEntry[] = [
  { ruleId: "js.eval-injection", suffix: "app/routes/contributions.js", count: 3, label: "3x eval() in contributions.js" },
  { ruleId: "js.ssrf", suffix: "app/routes/research.js", count: 1, label: "SSRF in research.js" },
];

function finding(ruleId: string, file: string, startLine: number): LiveFinding {
  return { ruleId, file, startLine };
}

describe("diffExpected", () => {
  it("returns no failures when findings exactly match the expected set", () => {
    const findings = [
      finding("js.eval-injection", "app/routes/contributions.js", 10),
      finding("js.eval-injection", "app/routes/contributions.js", 20),
      finding("js.eval-injection", "app/routes/contributions.js", 30),
      finding("js.ssrf", "app/routes/research.js", 5),
    ];
    expect(diffExpected(findings, EXPECTED)).toEqual([]);
  });

  it("names a mismatched (missing/undercounted) expected entry", () => {
    const findings = [
      finding("js.eval-injection", "app/routes/contributions.js", 10),
      finding("js.ssrf", "app/routes/research.js", 5),
    ];
    const failures = diffExpected(findings, EXPECTED);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("expected exactly 3 'js.eval-injection' finding(s)");
    expect(failures[0]).toContain("got 1");
    expect(failures[0]).toContain("3x eval() in contributions.js");
  });

  it("names an extra/unexpected finding with the first line it occurred on", () => {
    const findings = [
      finding("js.eval-injection", "app/routes/contributions.js", 10),
      finding("js.eval-injection", "app/routes/contributions.js", 20),
      finding("js.eval-injection", "app/routes/contributions.js", 30),
      finding("js.ssrf", "app/routes/research.js", 5),
      finding("js.open-redirect", "app/routes/index.js", 42),
      finding("js.open-redirect", "app/routes/index.js", 99),
    ];
    const failures = diffExpected(findings, EXPECTED);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("2 finding(s) outside the 2 expected");
    expect(failures[0]).toContain("js.open-redirect@app/routes/index.js x2");
    expect(failures[0]).toContain("first at line 42");
    expect(failures[0]).toContain("must be added to the expected set:");
  });

  it("names the concrete place to edit when expectedSetRef is given", () => {
    const findings = [
      finding("js.eval-injection", "app/routes/contributions.js", 10),
      finding("js.eval-injection", "app/routes/contributions.js", 20),
      finding("js.eval-injection", "app/routes/contributions.js", 30),
      finding("js.ssrf", "app/routes/research.js", 5),
      finding("js.open-redirect", "app/routes/index.js", 42),
    ];
    const failures = diffExpected(findings, EXPECTED, "TARGETS.nodegoat.expected in scripts/validate-live.mjs");
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("must be added to TARGETS.nodegoat.expected in scripts/validate-live.mjs:");
  });
});

describe("diffExpected with exact lines", () => {
  const LINED: LiveExpectedEntry[] = [
    { ruleId: "rb.sql-injection", suffix: "app/users_controller.rb", count: 2, label: "SQLi", lines: [29, 12] },
  ];

  it("returns no failures when the matching findings sit on exactly the expected lines", () => {
    const findings = [
      finding("rb.sql-injection", "app/users_controller.rb", 29),
      finding("rb.sql-injection", "app\\users_controller.rb", 12),
    ];
    expect(diffExpected(findings, LINED)).toEqual([]);
  });

  it("reports one message naming expected vs got when a finding moved to another line", () => {
    const findings = [
      finding("rb.sql-injection", "app/users_controller.rb", 29),
      finding("rb.sql-injection", "app/users_controller.rb", 13),
    ];
    const failures = diffExpected(findings, LINED);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("'rb.sql-injection'");
    expect(failures[0]).toContain("expected lines [12, 29]");
    expect(failures[0]).toContain("got [13, 29]");
    expect(failures[0]).toContain("SQLi");
  });

  it("reports a single message when both the count and the lines are wrong", () => {
    const failures = diffExpected([finding("rb.sql-injection", "app/users_controller.rb", 29)], LINED);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("expected exactly 2");
    expect(failures[0]).toContain("got [29]");
  });

  it("ignores lines entirely on rows that omit them", () => {
    const findings = [
      finding("js.eval-injection", "app/routes/contributions.js", 1),
      finding("js.eval-injection", "app/routes/contributions.js", 1),
      finding("js.eval-injection", "app/routes/contributions.js", 999),
      finding("js.ssrf", "app/routes/research.js", 7),
    ];
    expect(diffExpected(findings, EXPECTED)).toEqual([]);
  });

  it("compares duplicate lines as a multiset", () => {
    const dup: LiveExpectedEntry[] = [
      { ruleId: "rb.redos", suffix: "t.rb", count: 2, label: "two on one line", lines: [5, 5] },
    ];
    expect(diffExpected([finding("rb.redos", "t.rb", 5), finding("rb.redos", "t.rb", 5)], dup)).toEqual([]);
    const failures = diffExpected([finding("rb.redos", "t.rb", 5), finding("rb.redos", "t.rb", 6)], dup);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("expected lines [5, 5], got [5, 6]");
  });

  it("reports a row whose lines disagree with its count as a table error naming the label", () => {
    const bad: LiveExpectedEntry[] = [
      { ruleId: "rb.xss", suffix: "a.rb", count: 2, label: "xss row", lines: [3] },
    ];
    const failures = diffExpected([finding("rb.xss", "a.rb", 3)], bad, "TARGETS.x.expected");
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("table error in TARGETS.x.expected");
    expect(failures[0]).toContain("'xss row'");
    expect(failures[0]).toContain("count 2 but lists 1 line(s)");
  });

  it("sorts a finding without a start line first and shows it as '?'", () => {
    const row: LiveExpectedEntry[] = [{ ruleId: "rb.x", suffix: "a.rb", count: 2, label: "x", lines: [4, 7] }];
    const failures = diffExpected([{ ruleId: "rb.x", file: "a.rb" }, finding("rb.x", "a.rb", 7)], row);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain("got [?, 7]");
  });
});

describe("fingerprintSnapshot", () => {
  it("writes '?' for a missing start line or fingerprint", () => {
    expect(fingerprintSnapshot([{ ruleId: "r", file: "a.js" }, { ruleId: "r", file: "b.js", startLine: 2 }])).toEqual([
      "r\ta.js\t?\t?",
      "r\tb.js\t2\t?",
    ]);
  });

  it("emits sorted, de-duplicated tab-separated lines with forward-slashed paths", () => {
    const findings: LiveFinding[] = [
      { ruleId: "js.xss", file: "lib\\b.js", startLine: 9, fingerprint: "ff" },
      { ruleId: "js.eval-injection", file: "app/a.js", startLine: 3, fingerprint: "aa" },
      { ruleId: "js.xss", file: "lib/b.js", startLine: 9, fingerprint: "ff" },
    ];
    expect(fingerprintSnapshot(findings)).toEqual([
      "js.eval-injection\tapp/a.js\t3\taa",
      "js.xss\tlib/b.js\t9\tff",
    ]);
  });

  it("returns an empty snapshot for no findings", () => {
    expect(fingerprintSnapshot([])).toEqual([]);
  });
});

describe("diffFingerprints", () => {
  it("reports lines only in now as added and lines only in base as removed", () => {
    const base = ["a\tx\t1\tf1", "b\ty\t2\tf2"];
    const now = ["b\ty\t2\tf2", "c\tz\t3\tf3"];
    expect(diffFingerprints(base, now)).toEqual({ added: ["c\tz\t3\tf3"], removed: ["a\tx\t1\tf1"] });
  });

  it("reports nothing when the snapshots are identical", () => {
    const snap = ["a\tx\t1\tf1"];
    expect(diffFingerprints(snap, [...snap])).toEqual({ added: [], removed: [] });
  });

  it("treats duplicate rows as one (snapshots are sets)", () => {
    expect(diffFingerprints(["a", "a", "b"], ["b", "c", "c"])).toEqual({ added: ["c"], removed: ["a"] });
  });
});

describe("compareFingerprintBaseline", () => {
  const SNAP = ["r\ta.js\t1\tf1", "r\tb.js\t2\tf2"];

  it("fails on a missing baseline with a regenerate hint", () => {
    const msgs = compareFingerprintBaseline(undefined, SNAP, "base/t.txt");
    expect(msgs).toHaveLength(1);
    expect(msgs[0]).toContain("base/t.txt is missing");
    expect(msgs[0]).toContain("regenerate with --fingerprints-out=<dir> on a known-good commit");
  });

  it("passes on an identical baseline, tolerating CRLF and a trailing blank line", () => {
    expect(compareFingerprintBaseline(SNAP.join("\r\n") + "\r\n", SNAP, "t.txt")).toEqual([]);
    expect(compareFingerprintBaseline(SNAP.join("\n") + "\n", SNAP, "t.txt")).toEqual([]);
  });

  it("lists added and removed lines with a regenerate hint when they differ", () => {
    const msgs = compareFingerprintBaseline("r\ta.js\t1\tf1\nr\tc.js\t3\tf3\n", SNAP, "t.txt");
    expect(msgs).toHaveLength(1);
    expect(msgs[0]).toContain("(+1 / -1)");
    expect(msgs[0]).toContain("regenerate with --fingerprints-out=<dir>");
    expect(msgs[0]).toContain("added (1):\n      r\tb.js\t2\tf2");
    expect(msgs[0]).toContain("removed (1):\n      r\tc.js\t3\tf3");
  });

  it("caps each listing at FINGERPRINT_DIFF_LIMIT lines", () => {
    const now = Array.from({ length: FINGERPRINT_DIFF_LIMIT + 3 }, (_, i) => `r\tf${String(i).padStart(2, "0")}\t1\tx`);
    const msgs = compareFingerprintBaseline("", now, "t.txt");
    expect(msgs[0]).toContain(`added (${FINGERPRINT_DIFF_LIMIT + 3})`);
    expect(msgs[0]).toContain("... 3 more");
  });
});

describe("parseLiveArgs", () => {
  const abs = (p: string) => `/abs/${p}`;

  it("defaults to every target and no fingerprint dirs", () => {
    expect(parseLiveArgs([])).toEqual({});
    expect(parseLiveArgs(["--target=all"])).toEqual({});
  });

  it("parses targets and resolves both fingerprint dirs", () => {
    expect(
      parseLiveArgs(["--target=nodegoat,dvna", "--fingerprints-out=o", "--fingerprints-baseline=b"], abs),
    ).toEqual({ targets: ["nodegoat", "dvna"], fingerprintsOut: "/abs/o", fingerprintsBaseline: "/abs/b" });
  });

  it.each([
    ["a typo", ["--fingerprint-baseline=b"]],
    ["the space-separated form", ["--fingerprints-baseline", "b"]],
    ["an unknown flag", ["--verbose"]],
    ["a positional", ["nodegoat"]],
  ])("rejects %s", (_name, argv) => {
    const r = parseLiveArgs(argv);
    expect("error" in r && r.error).toContain("unknown or malformed argument");
  });

  it("rejects an empty value and a repeated flag", () => {
    expect(parseLiveArgs(["--fingerprints-out="])).toEqual({ error: "--fingerprints-out= needs a non-empty value" });
    expect(parseLiveArgs(["--target=a", "--target=b"])).toEqual({ error: "--target= given more than once" });
  });

  it("refuses the same directory for out and baseline after resolving", () => {
    const r = parseLiveArgs(["--fingerprints-out=./d", "--fingerprints-baseline=d"], (p) => p.replace(/^\.\//, "/x/").replace(/^d$/, "/x/d"));
    expect("error" in r && r.error).toContain("both name /x/d");
  });
});

describe("partitionBySubset", () => {
  it("splits findings into in-subset and outside-subset groups by predicate", () => {
    const findings = [
      finding("js.xss-response", "lib/router/index.js", 1),
      finding("js.open-redirect", "examples/basic/app.js", 2),
      finding("js.xss-response", "lib/view.js", 3),
      finding("js.eval-injection", "test/exports.js", 4),
    ];
    const { inSubset, outsideSubset } = partitionBySubset(findings, (f) => /^lib[\\/]/.test(f.file));
    expect(inSubset.map((f) => f.file)).toEqual(["lib/router/index.js", "lib/view.js"]);
    expect(outsideSubset.map((f) => f.file)).toEqual(["examples/basic/app.js", "test/exports.js"]);
  });

  it("returns empty groups for an empty findings list", () => {
    const { inSubset, outsideSubset } = partitionBySubset([], () => true);
    expect(inSubset).toEqual([]);
    expect(outsideSubset).toEqual([]);
  });
});

describe("scoreAgainstCsv (OWASP Benchmark scorecard)", () => {
  const CSV = [
    "# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1",
    "BenchmarkTest00001,sqli,true,89",
    "BenchmarkTest00002,sqli,true,89",
    "BenchmarkTest00003,sqli,true,89",
    "BenchmarkTest00004,sqli,false,89",
    "BenchmarkTest00005,xss,false,79",
    "BenchmarkTest00006,xss,false,79",
  ].join("\n");
  const MAP = { sqli: ["java.sql-injection"], xss: ["java.xss"] };
  const f = (ruleId: string, test: string): LiveFinding =>
    ({ ruleId, file: `src/main/java/org/owasp/benchmark/testcode/${test}.java`, startLine: 1 });

  it("scores each test case once per category: TP/FN on real cases, FP/TN on fake ones", () => {
    const findings = [
      f("java.sql-injection", "BenchmarkTest00001"),
      f("java.sql-injection", "BenchmarkTest00001"), // a second finding in the same case counts once
      f("java.sql-injection", "BenchmarkTest00002"),
      f("java.sql-injection", "BenchmarkTest00004"), // fake case flagged: FP
      f("java.xss", "BenchmarkTest00003"),           // wrong category for that case: ignored
    ];
    const s = scoreAgainstCsv(findings, CSV, MAP);
    expect(s.sqli).toEqual({ tp: 2, fn: 1, fp: 1, tn: 0, tpr: 2 / 3, fpr: 1 });
    expect(s.xss).toEqual({ tp: 0, fn: 0, fp: 0, tn: 2, tpr: null, fpr: 0 });
  });

  it("skips categories with no mapped rule and ignores files that are not test cases", () => {
    const s = scoreAgainstCsv([f("java.sql-injection", "Helper")], CSV + "\nBenchmarkTest00007,trustbound,true,501", MAP);
    expect(s.trustbound).toBeUndefined();
    expect(s.sqli!.fp + s.sqli!.tp).toBe(0);
  });
});
