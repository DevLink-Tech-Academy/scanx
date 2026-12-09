import { DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS } from "@scanx-sec/core";
import { expansionDefault, isExpansion } from "./filters.js";

export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Identifier prefixes/suffixes are bounded ({0,64}) on purpose: an unbounded
// `*` here makes the engine retry every prefix length at every start offset,
// which is quadratic on long unbroken runs of identifier characters (ReDoS).
// `auth` excludes only what is not a credential (FP tuning S3, review I7): author /
// authority / authorised, authentic* — authorizationHeader, authKeyValue, authPass stay.
const IDENT =
  "[A-Za-z0-9_.]{0,64}(?:secret|token|passwd|password|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth(?!or(?!ization)|entic))[A-Za-z0-9_]{0,64}";

// The closing quote must be the opening one (FP tuning S1b): otherwise a value
// could start at one quote and end at an unrelated one later on the line.
const QUOTED_ASSIGNMENT = new RegExp(
  `(${IDENT})\\s*[:=]\\s*(["'\`])([^"'\`\\r\\n]{16,})\\2`, "i");

// INI / properties / env style: key = value with no quotes. The value class is
// restricted to token-ish characters and must end at whitespace or EOL so a
// trailing comment ("# rotate me") never joins the value.
const UNQUOTED_ASSIGNMENT = new RegExp(
  `(${IDENT})\\s*[:=]\\s*([A-Za-z0-9+/_.=-]{16,})(?=\\s|$)`, "i");

const ENTROPY_THRESHOLD = 3.8;
// Hex-only tokens (sha/oauth hex, uuids) are capped near log2(16) = 4 bits per
// char, so realistic hex secrets score ~3.4-3.7 and need a lower bar. The
// minimum length (19+) keeps short digit runs and timestamps out.
const HEXISH = /^[0-9a-f][0-9a-f-]{18,}$/i;
const HEXISH_THRESHOLD = 3.0;

/** A command line, not a value (FP tuning S1b): whitespace-led, or a ` | ` / ` && ` pipeline
 * (`;` alone is not one: connection strings use `; ` — review I8). */
const SHELL_TEXT = /^\s|\s(\||&&)\s/;

const DEFAULT_ALLOW: readonly RegExp[] = DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS.map((p) => new RegExp(p));

export interface EntropyOptions {
  /** Values matching one of these are names, not secrets (`secrets.valueAllowPatterns`); defaults to the config default. */
  valueAllow?: readonly RegExp[];
}

export function findEntropySecrets(line: string, opts: EntropyOptions = {}): { value: string; identifier: string }[] {
  let identifier: string, value: string;
  const q = QUOTED_ASSIGNMENT.exec(line);
  if (q) {
    [, identifier, , value] = q as unknown as [string, string, string, string];
  } else {
    const m = UNQUOTED_ASSIGNMENT.exec(line);
    // Unquoted matches also catch type annotations and identifier references
    // ("password: UntypedFormControl"). Real tokens essentially always carry
    // digits; type and identifier names essentially never do.
    if (!m || !/[0-9]/.test(m[2]!)) return [];
    [, identifier, value] = m as unknown as [string, string, string];
  }
  if (isExpansion(value)) {
    // A pure expansion is a placeholder; `${NAME:default}` carries a literal default (review I6).
    const d = expansionDefault(value);
    if (d === null || d.length < 16) return [];
    value = d;
  }
  if (SHELL_TEXT.test(value)) return [];
  if ((opts.valueAllow ?? DEFAULT_ALLOW).some((re) => re.test(value))) return [];
  const threshold = HEXISH.test(value) ? HEXISH_THRESHOLD : ENTROPY_THRESHOLD;
  if (shannonEntropy(value) < threshold) return [];
  return [{ value, identifier }];
}
