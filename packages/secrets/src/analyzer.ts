import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import {
  computeFingerprint, mapBounded, SEVERITY_ORDER,
  type Analyzer, type AnalyzerContext, type Finding, type ScanTarget, type Severity,
} from "@scanx-sec/core";
import { SECRET_PATTERNS } from "./patterns.js";
import { findEntropySecrets } from "./entropy.js";
import { isIgnorablePath, isPlaceholderValue, isTestPath, SECRETS_EXTRA_TEST_DIRS } from "./filters.js";

const MAX_FILE_BYTES = 1024 * 1024;
/**
 * Lines longer than this are not scanned at all. Minified bundles, base64 blobs
 * and data URIs produce single lines of hundreds of kilobytes; scanning them is
 * both slow and useless — a real secret living on a 4KB+ line is vanishingly rare.
 */
const MAX_LINE_CHARS = 4096;

/**
 * Files read at once. Matching is CPU-bound and synchronous, so this bounds the
 * file reads that feed it rather than the matching itself; it exists so a repo
 * with thousands of files does not open all of them at the same time.
 */
const CONCURRENCY = 8;

export interface SecretsAnalyzerOptions {
  /**
   * FP tuning S4: whether `rel` is test code by its LANGUAGE's naming convention
   * (`FooTest.java`, `FooIT.java`, `test_a.py`) — the sast language executors'
   * `testFilePattern`, injected by the CLI so this package stays grammar-free.
   * Test directories (`sast.testDirs` + `fixtures`) and `.test.` / `.spec.`
   * names are recognised here without it.
   */
  isTestFile?: (rel: string) => boolean;
}

/** Per-run settings, read once from the config. */
interface RunSettings { testDirs: readonly string[]; testSeverity: Severity; valueAllow: readonly RegExp[] }

/** The lower (less severe) of two severities. */
const lower = (a: Severity, b: Severity): Severity => (SEVERITY_ORDER.indexOf(a) >= SEVERITY_ORDER.indexOf(b) ? a : b);

export class SecretsAnalyzer implements Analyzer {
  readonly name = "secrets" as const;

  constructor(private readonly opts: SecretsAnalyzerOptions = {}) {}

  async run(target: ScanTarget, ctx: AnalyzerContext): Promise<Finding[]> {
    const run: RunSettings = {
      testDirs: [...new Set([...ctx.config.sast.testDirs, ...SECRETS_EXTRA_TEST_DIRS])],
      testSeverity: ctx.config.secrets.testSeverity,
      valueAllow: ctx.config.secrets.valueAllowPatterns.map((p) => new RegExp(p)),
    };
    // mapBounded preserves input order, so the flattened result is identical to
    // the previous sequential loop's — file order, then line order within a file.
    const perFile = await mapBounded(target.files, CONCURRENCY, (rel) => this.scanFile(target.rootDir, rel, ctx, run));
    return perFile.flat();
  }

  private async scanFile(rootDir: string, rel: string, ctx: AnalyzerContext, run: RunSettings): Promise<Finding[]> {
    if (isIgnorablePath(rel)) { ctx.reportSkip(rel, "ignored-path"); return []; }
    let source: string;
    try {
      const abs = join(rootDir, rel);
      if ((await stat(abs)).size > MAX_FILE_BYTES) {
        ctx.reportSkip(rel, "too-large");
        return [];
      }
      source = await readFile(abs, "utf8");
    } catch {
      ctx.reportSkip(rel, "unreadable");
      return [];
    }
    if (source.includes("\u0000")) { ctx.reportSkip(rel, "binary"); return []; } // binary
    const findings: Finding[] = [];
    const lines = source.split(/\r?\n/);
    // FP tuning S4: test code is reported, at the configured (lower) severity.
    const testCode = isTestPath(rel, run.testDirs) || this.opts.isTestFile?.(rel) === true;
    const adjust = (severity: Severity): Severity => (testCode ? lower(severity, run.testSeverity) : severity);
    const testMeta = testCode ? { testCode: true } : {};
    let overlong = 0;
    lines.forEach((line, i) => {
      if (line.length > MAX_LINE_CHARS) { overlong++; return; }
      for (const p of SECRET_PATTERNS) {
        const m = line.match(p.regex);
        if (!m) continue;
        if (p.verify && !p.verify(lines, i, m)) continue;
        const placeholder = isPlaceholderValue(m[0]) || p.placeholder?.(m) === true;
        const severity: Severity = adjust(placeholder ? "info" : p.severity);
        findings.push({
          ruleId: `secrets-${p.id}`,
          analyzer: "secrets",
          severity,
          cwe: "CWE-798",
          owasp: "A07:2021",
          message: placeholder
            ? `${p.name} detected in source (looks like a placeholder/example value)`
            : `${p.name} detected in source`,
          file: rel,
          startLine: i + 1,
          endLine: i + 1,
          fix: "Remove the secret from source, rotate it, and load it from environment/secret manager.",
          fingerprint: computeFingerprint({ ruleId: `secrets-${p.id}`, file: rel, context: line.trim() }),
          metadata: placeholder ? { pattern: p.id, placeholder: true, ...testMeta } : { pattern: p.id, ...testMeta },
        });
      }
      for (const hit of findEntropySecrets(line, { valueAllow: run.valueAllow })) {
        if (isPlaceholderValue(hit.value)) continue;
        // FP tuning S1: a literal that begins with `$` but is not an expansion may be a
        // template the code fills in or a real password: kept, at medium (review M2).
        const base: Severity = hit.value.startsWith("$") ? "medium" : "high";
        findings.push({
          ruleId: "secrets-high-entropy",
          analyzer: "secrets",
          severity: adjust(base),
          cwe: "CWE-798",
          owasp: "A07:2021",
          message: `High-entropy value assigned to credential-like identifier '${hit.identifier}'`,
          file: rel,
          startLine: i + 1,
          endLine: i + 1,
          fix: "If this is a real credential, remove and rotate it; load secrets from the environment.",
          fingerprint: computeFingerprint({ ruleId: "secrets-high-entropy", file: rel, context: line.trim() }),
          metadata: { identifier: hit.identifier, ...testMeta },
        });
      }
    });
    if (overlong > 0) {
      ctx.warn(
        `skipped ${overlong} overlong lines in ${rel} (over ${MAX_LINE_CHARS} chars; neither pattern ` +
        `nor entropy matching is applied — secrets on 4KB+ lines are vanishingly rare)`,
      );
    }
    return findings;
  }
}
