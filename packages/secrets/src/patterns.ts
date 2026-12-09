import type { Severity } from "@scanx-sec/core";
import { isExpansion } from "./filters.js";

export interface SecretPattern {
  id: string;
  name: string;
  regex: RegExp;
  severity: Severity;
  /** Optional: the match is a real secret only if this holds (`lines[i]` is the matching line). */
  verify?: (lines: readonly string[], i: number, match: RegExpMatchArray) => boolean;
  /** Optional: the match is a placeholder (reported at info) when this holds. */
  placeholder?: (match: RegExpMatchArray) => boolean;
}

const PEM_END = /-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/;
/** A bare line of base64 (a PEM file, a YAML block scalar, a Java text block). */
const B64_LINE = /^[A-Za-z0-9+/]{16,}={0,2}$/;
/** The literal key body a real private key carries between its BEGIN and END lines. */
const MIN_KEY_BODY = 64;
/** A line comment's leading marker (`#`, `//`, `*`, `--`, `;`), stripped before a body line is read. */
const COMMENT_LEAD = /^(#+|\/\/+|\/?\*+|--+|;+)\s*/;
/** How far past the BEGIN line the body is looked for. */
const MAX_KEY_LINES = 200;

/** Base64 characters in `text` once string escapes and whitespace are gone, when nothing else is in it. */
function b64Length(text: string): number {
  const t = text.replace(/\\[nrt]/g, "").replace(/\s+/g, "");
  return /^[A-Za-z0-9+/]+={0,2}$/.test(t) ? t.length : 0;
}

/**
 * FP tuning P1: a private-key header counts only when a LITERAL key body (64+
 * base64 characters) follows it before the END line — in the rest of the same
 * string literal, in bare base64 lines (a .pem / .key file, a YAML block, a text
 * block), or in string literals on the following lines (a concatenated constant).
 * A header mentioned in a comment / javadoc, and a PEM assembled at run time from
 * a computed body, are not keys.
 */
function hasPemBody(lines: readonly string[], i: number, m: RegExpMatchArray): boolean {
  const line = lines[i]!;
  // A header inside javadoc prose (`{@code -----BEGIN ...}`) is a mention. A commented-out
  // key still counts when its BODY follows (review I9): comment markers are stripped below.
  if (/\{@code\s*$/.test(line.slice(0, m.index ?? 0))) return false;
  let total = 0;
  // The rest of the header's own literal (or line), up to the END marker or a closing quote.
  const rest = line.slice((m.index ?? 0) + m[0].length);
  const endAt = rest.search(PEM_END);
  const tail = (endAt >= 0 ? rest.slice(0, endAt) : rest).split(/["'`]/)[0]!;
  total += b64Length(tail);
  if (endAt < 0) {
    for (let k = i + 1; k < lines.length && k <= i + MAX_KEY_LINES && total < MIN_KEY_BODY; k++) {
      const raw = lines[k]!;
      const end = raw.search(PEM_END);
      const text = (end >= 0 ? raw.slice(0, end) : raw).trim().replace(COMMENT_LEAD, "");
      if (B64_LINE.test(text)) total += text.length;
      else for (const lit of text.matchAll(/"([^"]*)"|'([^']*)'/g)) total += b64Length(lit[1] ?? lit[2] ?? "");
      if (end >= 0) break;
    }
  }
  return total >= MIN_KEY_BODY;
}

/** FP tuning S1: url credentials whose PASSWORD part is an expansion (`${DB_PASSWORD}`). */
function urlPasswordIsExpansion(m: RegExpMatchArray): boolean {
  const auth = m[0].replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const at = auth.lastIndexOf("@");
  const colon = auth.indexOf(":");
  if (at < 0 || colon < 0 || colon > at) return false;
  return isExpansion(auth.slice(colon + 1, at));
}

export const SECRET_PATTERNS: SecretPattern[] = [
  { id: "aws-access-key", name: "AWS access key ID", severity: "critical",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: "github-token", name: "GitHub token", severity: "critical",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b/ },
  { id: "gitlab-token", name: "GitLab personal access token", severity: "critical",
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/ },
  { id: "slack-token", name: "Slack token", severity: "high",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "stripe-key", name: "Stripe live secret key", severity: "critical",
    regex: /\bsk_live_[A-Za-z0-9]{24,}\b/ },
  { id: "google-api-key", name: "Google API key", severity: "high",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "npm-token", name: "npm access token", severity: "high",
    regex: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: "twilio-key", name: "Twilio API key", severity: "high",
    regex: /\bSK[0-9a-f]{32}\b/ },
  { id: "private-key", name: "Private key block", severity: "critical",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/, verify: hasPemBody },
  { id: "jwt", name: "JSON Web Token", severity: "high",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  // Username may itself contain '@' (git-credentials store urlencodes some but
  // not all cases), so the user part only excludes ':'; the greedy password
  // part ends at the LAST '@' before the host.
  { id: "url-credentials", name: "Credentials embedded in URL", severity: "high",
    regex: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:]+:[^\s/]{6,}@[^\s/]+/i, placeholder: urlPasswordIsExpansion },
  { id: "azure-connection-string", name: "Azure storage AccountKey", severity: "critical",
    regex: /AccountKey=[A-Za-z0-9+/]{40,}={0,2}/ },
  { id: "npmrc-auth", name: "npm registry auth credential (_auth/_authToken)", severity: "high",
    regex: /(?:^|[^A-Za-z0-9])_auth(?:Token)?\s*=\s*[A-Za-z0-9+/=-]{8,}/ },
  { id: "xml-password", name: "Password in XML element", severity: "high",
    regex: /<Pass(?:word)?(?=[\s>])[^>]*>([^<\r\n]{4,})<\/Pass(?:word)?>/i },
  { id: "php-define-secret", name: "Hardcoded secret in PHP define()", severity: "high",
    regex: /define\s*\(\s*(['"])[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|AUTH|_KEY|_SALT)[A-Z0-9_]*\1\s*,\s*['"][^'"]{4,}['"]\s*\)/i },
];
