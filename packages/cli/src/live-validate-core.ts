/**
 * Pure, network-free helpers backing scripts/validate-live.mjs's per-target
 * acceptance checks. Extracted from the original scripts/validate-nodegoat.mjs
 * (Plan 4 Task 2) so the set-equality diffing and subset-partitioning
 * algorithms have unit coverage — the .mjs harness itself stays a plain,
 * dependency-free Node script and dynamically imports this module at
 * runtime (see scripts/validate-live.mjs), rather than duplicating the logic.
 *
 * No language/grammar facts live here — this is generic finding-shape
 * bookkeeping, not analyzer behavior.
 */

/** The subset of a CLI JSON finding these helpers actually look at. */
export interface LiveFinding {
  ruleId: string;
  file: string;
  startLine?: number;
  [key: string]: unknown;
}

/** One row of a target's expected-findings table: an exact count of
 * `ruleId` findings whose `file` ends with `suffix` (a path suffix, not a
 * bare file name — see scripts/validate-live.mjs for why). `label` is a
 * human-readable description used only in failure messages. `lines`, when
 * present, pins the matching findings' start lines exactly (compared as
 * sorted multisets) so a finding that moves within its file fails too. */
export interface LiveExpectedEntry {
  ruleId: string;
  suffix: string;
  count: number;
  label: string;
  lines?: number[];
}

/** True when `file` (root-relative, forward- or back-slashed) ends with the
 * given path `suffix`. */
export function suffixMatch(file: string, suffix: string): boolean {
  return file.replace(/\\/g, "/").endsWith(suffix);
}

function matching(findings: LiveFinding[], ruleId: string, suffix: string): LiveFinding[] {
  return findings.filter((f) => f.ruleId === ruleId && suffixMatch(f.file, suffix));
}

/** A finding without a start line sorts as -1 and displays as "?". */
const MISSING_LINE = -1;

function lineOf(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : MISSING_LINE;
}

function sortedLines(lines: readonly unknown[]): number[] {
  return lines.map(lineOf).sort((a, b) => a - b);
}

function showLines(lines: readonly number[]): string {
  return `[${lines.map((l) => (l === MISSING_LINE ? "?" : String(l))).join(", ")}]`;
}

/**
 * Diffs `findings` against `expected` as SET EQUALITY, not a lower bound:
 * every expected (ruleId, suffix) pair must appear at exactly its expected
 * count (the recall half), and no finding may fall outside the expected
 * pairs (the precision half). Returns one message per failing expected
 * entry, plus at most one aggregate message naming every unexpected
 * finding — grouped per distinct (ruleId, file), each group carrying the
 * FIRST line it occurred on. Returns `[]` when the sets match exactly.
 *
 * Messages carry no target name/prefix — callers (one per registry target)
 * prepend their own label so the same diff logic serves every target.
 *
 * `expectedSetRef` names the concrete place a maintainer must edit to add a
 * newly-discovered true positive (or investigate a false positive) — e.g.
 * `"TARGETS.nodegoat.expected in scripts/validate-live.mjs"` — and is
 * folded into the unexpected-findings message. Defaults to the vague "the
 * expected set" for callers (and tests) that don't have a concrete
 * location to offer; every production caller in scripts/validate-live.mjs
 * passes one.
 */
export function diffExpected(
  findings: LiveFinding[],
  expected: LiveExpectedEntry[],
  expectedSetRef = "the expected set",
): string[] {
  const failures: string[] = [];

  for (const exp of expected) {
    // A row whose `lines` disagree with its `count` is a table bug, reported
    // as such rather than diffed (either half could be the typo).
    if (exp.lines && exp.lines.length !== exp.count) {
      failures.push(
        `expected-set table error in ${expectedSetRef}: row '${exp.label}' (${exp.ruleId} *${exp.suffix}) ` +
          `has count ${exp.count} but lists ${exp.lines.length} line(s)`,
      );
      continue;
    }
    const hits = matching(findings, exp.ruleId, exp.suffix);
    const got = hits.length;
    // At most one message per row: a count mismatch on a lined row also
    // names the lines, so the maintainer sees both halves in one place.
    // Lines compare as sorted multisets, so duplicates count.
    const want = exp.lines ? sortedLines(exp.lines) : undefined;
    const gotLines = want ? sortedLines(hits.map((f) => f.startLine)) : undefined;
    const linesDiffer = want !== undefined && want.join(",") !== gotLines!.join(",");
    const lineNote = want ? `expected lines ${showLines(want)}, got ${showLines(gotLines!)}` : "";
    if (got !== exp.count) {
      failures.push(
        `expected exactly ${exp.count} '${exp.ruleId}' finding(s) matching *${exp.suffix}, got ${got}` +
          `${want ? `; ${lineNote}` : ""} (${exp.label})`,
      );
    } else if (linesDiffer) {
      failures.push(`'${exp.ruleId}' finding(s) matching *${exp.suffix} moved: ${lineNote} (${exp.label})`);
    }
  }

  const unexpected = new Map<string, { count: number; firstLine: unknown }>();
  for (const f of findings) {
    if (expected.some((e) => e.ruleId === f.ruleId && suffixMatch(f.file, e.suffix))) continue;
    const key = `${f.ruleId}@${f.file.replace(/\\/g, "/")}`;
    const seen = unexpected.get(key);
    if (seen) seen.count += 1;
    else unexpected.set(key, { count: 1, firstLine: f.startLine });
  }
  if (unexpected.size > 0) {
    failures.push(
      `${[...unexpected.values()].reduce((a, v) => a + v.count, 0)} finding(s) outside the ` +
        `${expected.length} expected (ruleId, file) pairs — either a false positive or a new ` +
        `true positive that must be added to ${expectedSetRef}: ` +
        [...unexpected].map(([k, v]) => `${k} x${v.count} (first at line ${v.firstLine})`).join(", "),
    );
  }

  return failures;
}

/**
 * A stable, order-independent snapshot of a scan's findings, one line per
 * distinct `ruleId<TAB>file<TAB>startLine<TAB>fingerprint` line (paths
 * forward-slashed), sorted and de-duplicated. Comparing two snapshots sees a
 * finding that moved or changed identity, which count-based diffing cannot.
 * A missing start line or fingerprint is written as "?".
 */
export function fingerprintSnapshot(findings: LiveFinding[]): string[] {
  const lines = new Set<string>();
  for (const f of findings) {
    const fp = f["fingerprint"];
    const line = lineOf(f.startLine);
    lines.add(
      `${f.ruleId}\t${f.file.replace(/\\/g, "/")}\t${line === MISSING_LINE ? "?" : line}\t` +
        `${fp === undefined || fp === null || fp === "" ? "?" : String(fp)}`,
    );
  }
  return [...lines].sort();
}

/** Set difference of two snapshots: `added` is in `now` only, `removed` is in
 * `base` only; both sorted. */
export function diffFingerprints(
  base: readonly string[],
  now: readonly string[],
): { added: string[]; removed: string[] } {
  const b = new Set(base);
  const n = new Set(now);
  return {
    added: [...n].filter((l) => !b.has(l)).sort(),
    removed: [...b].filter((l) => !n.has(l)).sort(),
  };
}

/** How many added/removed snapshot lines a fingerprint failure lists. */
export const FINGERPRINT_DIFF_LIMIT = 20;

const REGENERATE_HINT = "(regenerate with --fingerprints-out=<dir> on a known-good commit)";

/**
 * Compares a target's snapshot against its baseline file's text. `baselineText`
 * is undefined when the file does not exist — a failure, never a skip.
 * Tolerates CRLF and blank lines in the file. Returns failure messages
 * (unprefixed; the caller adds the target label), `[]` when identical.
 */
export function compareFingerprintBaseline(
  baselineText: string | undefined,
  snapshot: readonly string[],
  baselineFile: string,
): string[] {
  if (baselineText === undefined) {
    return [`fingerprint baseline ${baselineFile} is missing ${REGENERATE_HINT}`];
  }
  const base = baselineText.split(/\r?\n/).filter((l) => l !== "");
  const { added, removed } = diffFingerprints(base, snapshot);
  if (added.length === 0 && removed.length === 0) return [];
  const show = (label: string, list: string[]): string =>
    list.length === 0
      ? ""
      : `\n    ${label} (${list.length}):\n` +
        list.slice(0, FINGERPRINT_DIFF_LIMIT).map((l) => `      ${l}`).join("\n") +
        (list.length > FINGERPRINT_DIFF_LIMIT ? `\n      ... ${list.length - FINGERPRINT_DIFF_LIMIT} more` : "");
  return [
    `fingerprints differ from baseline ${baselineFile} (+${added.length} / -${removed.length}) ` +
      `${REGENERATE_HINT}${show("added", added)}${show("removed", removed)}`,
  ];
}

/** Parsed command line of scripts/validate-live.mjs. */
export interface LiveArgs {
  /** Registry keys, or undefined for every target. */
  targets?: string[];
  fingerprintsOut?: string;
  fingerprintsBaseline?: string;
}

const LIVE_FLAGS = ["target", "fingerprints-out", "fingerprints-baseline"] as const;

/**
 * Strict parser for validate-live's arguments: only `--target=`,
 * `--fingerprints-out=` and `--fingerprints-baseline=`, each with a non-empty
 * value, at most once. Anything else (a typo, the space-separated
 * `--flag value` form, a stray positional) is an error, so a mistyped
 * baseline flag can never read as a silent pass. The two fingerprint
 * directories must differ (`resolvePath` makes the comparison absolute).
 * Returns `{ error }` instead of throwing so the caller picks the exit code.
 */
export function parseLiveArgs(
  argv: readonly string[],
  resolvePath: (p: string) => string = (p) => p,
): LiveArgs | { error: string } {
  const values = new Map<string, string>();
  for (const arg of argv) {
    const m = /^--([a-z-]+)=([\s\S]*)$/.exec(arg);
    const flag = m && (LIVE_FLAGS as readonly string[]).includes(m[1]!) ? m[1]! : undefined;
    if (!flag) {
      const known = LIVE_FLAGS.map((f) => `--${f}=<value>`).join(", ");
      return { error: `unknown or malformed argument '${arg}' (accepted: ${known}; use the '=' form)` };
    }
    if (m![2] === "") return { error: `--${flag}= needs a non-empty value` };
    if (values.has(flag)) return { error: `--${flag}= given more than once` };
    values.set(flag, m![2]!);
  }
  const target = values.get("target");
  const out: LiveArgs = {};
  if (target !== undefined && target !== "all") out.targets = target.split(",");
  const fo = values.get("fingerprints-out");
  const fb = values.get("fingerprints-baseline");
  if (fo !== undefined) out.fingerprintsOut = resolvePath(fo);
  if (fb !== undefined) out.fingerprintsBaseline = resolvePath(fb);
  if (out.fingerprintsOut !== undefined && out.fingerprintsOut === out.fingerprintsBaseline) {
    return {
      error: `--fingerprints-out and --fingerprints-baseline both name ${out.fingerprintsOut}; ` +
        `writing would overwrite the baseline being compared against — use different directories`,
    };
  }
  return out;
}

/**
 * Splits `findings` into those matching `predicate` (`inSubset`) and those
 * that don't (`outsideSubset`), preserving order. Used to scope a target's
 * exactness criterion to part of a repo (e.g. Express's `lib/`) while
 * still surfacing what fell outside it, informationally.
 */
export function partitionBySubset(
  findings: LiveFinding[],
  predicate: (f: LiveFinding) => boolean,
): { inSubset: LiveFinding[]; outsideSubset: LiveFinding[] } {
  const inSubset: LiveFinding[] = [];
  const outsideSubset: LiveFinding[] = [];
  for (const f of findings) {
    (predicate(f) ? inSubset : outsideSubset).push(f);
  }
  return { inSubset, outsideSubset };
}

/** Confusion counts and rates for one scorecard category. `tpr` is null when
 * the answer key has no real cases in that category (nothing to recall). */
export interface CategoryScore {
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  tpr: number | null;
  fpr: number | null;
}

/**
 * Scores `findings` against an OWASP-Benchmark-style answer key: CSV rows of
 * `test name, category, real vulnerability, cwe` (a `#` line is a header).
 * A test case is DETECTED when any finding whose ruleId is mapped to the
 * case's category lies in a file whose basename (sans extension) is the test
 * name — several findings in one case count once, and a finding of an
 * unrelated rule does not count. Categories with no mapped rule are omitted:
 * the scanner makes no claim there. Pure; the answer key is the adjudication.
 */
export function scoreAgainstCsv(
  findings: LiveFinding[],
  csvText: string,
  categoryMap: Record<string, string[]>,
): Record<string, CategoryScore> {
  const detected = new Map<string, Set<string>>(); // test name -> ruleIds found in it
  for (const f of findings) {
    const base = f.file.replace(/\\/g, "/").split("/").pop() ?? "";
    const test = base.replace(/\.[^.]+$/, "");
    let set = detected.get(test);
    if (!set) detected.set(test, (set = new Set()));
    set.add(f.ruleId);
  }
  const out: Record<string, CategoryScore> = {};
  for (const raw of csvText.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const [test, category, real] = line.split(",").map((c) => c.trim());
    if (!test || !category || !real) continue;
    const rules = categoryMap[category];
    if (!rules || rules.length === 0) continue;
    const s = (out[category] ??= { tp: 0, fn: 0, fp: 0, tn: 0, tpr: null, fpr: null });
    const hit = rules.some((r) => detected.get(test)?.has(r));
    if (real === "true") hit ? s.tp++ : s.fn++;
    else hit ? s.fp++ : s.tn++;
  }
  for (const s of Object.values(out)) {
    s.tpr = s.tp + s.fn > 0 ? s.tp / (s.tp + s.fn) : null;
    s.fpr = s.fp + s.tn > 0 ? s.fp / (s.fp + s.tn) : null;
  }
  return out;
}
