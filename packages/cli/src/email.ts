import { SEVERITY_ORDER, type Finding } from "@scanx-sec/core";
import { formatLongDate, type PdfReportMeta, type ScanReport } from "@scanx-sec/reporters";

/** SMTP settings — read from the environment only, never from scanx.yaml or code. */
export interface MailSettings {
  host: string;
  port: number;
  user?: string;
  password?: string;
  from: string;
  /** STARTTLS (or implicit TLS on 465) required before any credentials are sent. */
  requireTls: boolean;
}

export function resolveMailSettings(env: Record<string, string | undefined>): { settings: MailSettings } | { error: string } {
  const v = (k: string) => env[k]?.trim() || undefined;
  const missing = ["SCANX_SMTP_HOST", "SCANX_SMTP_FROM"].filter((k) => !v(k));
  if (missing.length > 0) return { error: `SMTP is not configured: set ${missing.join(", ")}` };
  const portText = v("SCANX_SMTP_PORT") ?? "587";
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port < 1 || port > 65535) return { error: "SCANX_SMTP_PORT must be a port number (1-65535)" };
  const user = v("SCANX_SMTP_USER");
  const password = env.SCANX_SMTP_PASSWORD || undefined;
  if (user && !password) return { error: "SCANX_SMTP_USER is set but SCANX_SMTP_PASSWORD is not" };
  const tls = (v("SCANX_SMTP_TLS") ?? "require").toLowerCase();
  if (tls !== "require" && tls !== "off") return { error: "SCANX_SMTP_TLS must be 'require' or 'off'" };
  return { settings: {
    host: v("SCANX_SMTP_HOST")!, port, ...(user ? { user, password: password! } : {}), from: v("SCANX_SMTP_FROM")!, requireTls: tls === "require",
  } };
}

/** The first pattern (`*` = any text, case-insensitive) the address matches, or null. */
export function skippedBy(address: string, patterns: readonly string[]): string | null {
  for (const p of patterns) {
    const re = new RegExp(`^${p.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "i");
    if (re.test(address.trim())) return p;
  }
  return null;
}

/**
 * Who gets a scan's report: `explicitTo` (--email-to) when given; else the
 * committer, unless missing or a no-reply address (commits made or merged in
 * GitHub's web UI are committed by noreply@github.com, the person is only the
 * author); else the author, under the same rule; else nobody, with the reason.
 */
export function reportRecipient(o: {
  explicitTo?: string; committerEmail: string | null; authorEmail?: string | null; skipRecipients: readonly string[];
}): { to: string } | { reason: string } {
  const explicit = o.explicitTo?.trim();
  if (explicit) return { to: explicit };
  const committer = o.committerEmail?.trim() || null;
  const author = o.authorEmail?.trim() || null;
  const committerSkip = committer ? skippedBy(committer, o.skipRecipients) : null;
  if (committer && !committerSkip) return { to: committer };
  const authorSkip = author ? skippedBy(author, o.skipRecipients) : null;
  if (author && !authorSkip) return { to: author };
  const hint = "use --email-to <address>";
  if (committer) {
    const also = author && author.toLowerCase() !== committer.toLowerCase() ? ` and so is author ${author} (matches '${authorSkip}')` : "";
    return { reason: `committer ${committer} is a no-reply address (matches '${committerSkip}')${also}; ${hint}` };
  }
  if (author) return { reason: `author ${author} is a no-reply address (matches '${authorSkip}') and the commit has no committer email; ${hint}` };
  return { reason: `the scanned commit has no committer email (${hint})` };
}

/**
 * The address a person's mail goes to from a commit's committer and author:
 * reportRecipient without --email-to, or else the committer (or author) as
 * given, so a caller reporting skips names the no-reply address.
 */
export function ownerAddress(committerEmail: string | null, authorEmail: string | null | undefined, skipRecipients: readonly string[]): string | null {
  const r = reportRecipient({ committerEmail, authorEmail: authorEmail ?? null, skipRecipients });
  return "to" in r ? r.to : committerEmail?.trim() || authorEmail?.trim() || null;
}

/** True when the address's domain is one of `domains` (exact, case-insensitive). */
export function emailDomainAllowed(address: string, domains: readonly string[]): boolean {
  const at = address.trim().lastIndexOf("@");
  if (at < 1) return false;
  const domain = address.trim().slice(at + 1).toLowerCase();
  return domains.some((d) => d.toLowerCase() === domain);
}

export function maskSecret(text: string, secret: string | undefined): string {
  return secret ? text.split(secret).join("***") : text;
}

const LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Information" } as const;

/** Most severe first, then file and line. */
export function bySeverity(a: Pick<Finding, "severity" | "file" | "startLine">, b: Pick<Finding, "severity" | "file" | "startLine">): number {
  return SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
    || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.startLine - b.startLine;
}

/**
 * The report mail. With `newFindings` (email.mode new-only) the subject counts
 * them and the body lists them first, most severe first; otherwise the
 * full-report subject.
 */
export function reportEmail(
  report: ScanReport, meta: PdfReportMeta, filename: string, newFindings?: Finding[],
): { subject: string; text: string } {
  const failOn = LABEL[report.failOn];
  const failed = report.failed || report.exitCode === 2;
  const project = meta.project ?? "scan";
  const where = [meta.branch, meta.commit ? meta.commit.slice(0, 8) : undefined].filter(Boolean).join(" @ ");
  const n = newFindings?.length ?? 0;
  const subject = newFindings
    ? `scanx: ${n} new finding${n === 1 ? "" : "s"} in ${project}${where ? ` (${where})` : ""}`
    : `scanx scan report: ${project}${where ? ` (${where})` : ""} - ${failed ? "Failed" : "Passed"}`;
  const counts = SEVERITY_ORDER.map((s) => `${LABEL[s]} ${report.findings.filter((f) => f.severity === s).length}`).join(", ");
  const lines = [
    `scanx scan report for ${project}`,
    "",
    ...(newFindings ? [
      `New findings (${n}):`,
      ...[...newFindings].sort(bySeverity).map((f) => `  ${f.severity.toUpperCase()} ${f.ruleId} ${f.file}:${f.startLine}`),
      "",
    ] : []),
    ...(meta.branch ? [`Branch: ${meta.branch}`] : []),
    ...(meta.commit ? [`Commit: ${meta.commit}`] : []),
    `Scanned: ${formatLongDate(meta.scannedAt)}`,
    `Result: ${report.failed
      ? `Failed (findings at or above ${failOn})`
      : report.exitCode === 2 ? "Failed (scanner degraded, --strict)" : `Passed (no findings at or above ${failOn})`}`,
    "",
    `Findings: ${report.findings.length} (${counts})`,
  ];
  if (meta.status && meta.status.previousScanId !== null) {
    lines.push(`New since previous scan: ${meta.status.newFingerprints.length}, fixed: ${meta.status.fixed.length}`);
  }
  lines.push("", `Attached: ${filename} (report) and ${jsonFilename(filename)} (scanx JSON, machine-readable)`, "", `-- scanx ${meta.scanxVersion}`);
  return { subject, text: lines.join("\n") };
}

export interface MailAttachment { filename: string; content: Buffer | string; contentType: string }

async function mailTransport(s: MailSettings, timeoutMs: number) {
  const { default: nodemailer } = await import("nodemailer");
  return nodemailer.createTransport({
    host: s.host, port: s.port, secure: s.port === 465, requireTLS: s.requireTls && s.port !== 465, ignoreTLS: !s.requireTls,
    ...(s.user ? { auth: { user: s.user, pass: s.password! } } : {}),
    connectionTimeout: timeoutMs, greetingTimeout: timeoutMs, socketTimeout: timeoutMs,
  });
}

/** Connects, negotiates TLS and logs in exactly as sendMail would, sending nothing; throws on failure. */
export async function verifyMail(s: MailSettings, timeoutMs: number): Promise<void> {
  const transport = await mailTransport(s, timeoutMs);
  try {
    await transport.verify();
  } finally {
    transport.close();
  }
}

/** One message over SMTP (STARTTLS required unless SCANX_SMTP_TLS=off); throws on failure. */
export async function sendMail(
  s: MailSettings, m: { to: string; subject: string; text: string; attachments: MailAttachment[] }, timeoutMs: number,
): Promise<void> {
  const transport = await mailTransport(s, timeoutMs);
  try {
    await transport.sendMail({ from: s.from, to: m.to, subject: m.subject, text: m.text, attachments: m.attachments });
  } finally {
    transport.close();
  }
}

export interface EmailOutcome {
  /** Lines for stderr. */
  stderr: string[];
  /** True when a mail was asked for and not sent (for --require-email). */
  failed: boolean;
  /** One line for logs: "sent to <address>" or "not sent (<reason>)". */
  outcome: string;
}

/**
 * Sends the PDF report to the reportRecipient: `explicitTo` (--email-to), or
 * the committer of the scanned commit, or its author — never an address that
 * matches a skip pattern (no-reply addresses such as a bot's or GitHub's).
 * Never throws: every problem is a stderr line and `failed`.
 */
export async function emailReport(input: {
  report: ScanReport;
  meta: PdfReportMeta;
  committerEmail: string | null;
  /** The scanned commit's author: the recipient when the committer is a no-reply address. */
  authorEmail?: string | null;
  explicitTo?: string;
  skipRecipients: readonly string[];
  timeoutMs: number;
  env: Record<string, string | undefined>;
  pdf: Buffer;
  /** The PDF's file name; the JSON report is attached as the same name with `.json`. */
  filename: string;
  /** The scanx JSON (v1) report. */
  json: string;
  /** email.mode new-only: the findings new since the previous scan (listed first; new-only subject). */
  newFindings?: Finding[];
}): Promise<EmailOutcome> {
  const fail = (m: string): EmailOutcome => ({ stderr: [`scanx: report not emailed: ${m}`], failed: true, outcome: `not sent (${m})` });
  const chosen = reportRecipient(input);
  if ("reason" in chosen) return fail(chosen.reason);
  const to = chosen.to;
  const r = resolveMailSettings(input.env);
  if ("error" in r) return fail(r.error);
  const s = r.settings;
  const { subject, text } = reportEmail(input.report, input.meta, input.filename, input.newFindings);
  try {
    await sendMail(s, {
      to, subject, text,
      attachments: [
        { filename: input.filename, content: input.pdf, contentType: "application/pdf" },
        { filename: jsonFilename(input.filename), content: input.json, contentType: "application/json" },
      ],
    }, input.timeoutMs);
  } catch (err) {
    return fail(`${maskSecret((err as Error)?.message ?? String(err), s.password)} (${s.host}:${s.port})`);
  }
  return { stderr: [`scanx: report emailed to ${to}`], failed: false, outcome: `sent to ${to}` };
}

/** `github.com/org/app:svc` → `app-svc-scan-report.pdf`. */
/** `weekly.pdf` → `weekly.json`. */
export function jsonFilename(pdfName: string): string {
  return `${pdfName.replace(/\.pdf$/i, "")}.json`;
}

export function reportFilename(project: string | undefined): string {
  const base = (project ?? "scanx").split("/").pop()!.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "scanx";
  return `${base}-scan-report.pdf`;
}
