import { SEVERITY_ORDER, type ScanxConfig } from "@scanx-sec/core";
import { maskUrl, openFindings, type Db, type OpenFinding } from "@scanx-sec/history";
import { bySeverity, emailDomainAllowed, maskSecret, ownerAddress, resolveMailSettings, sendMail, skippedBy } from "./email.js";

/** One person's weekly digest. */
export interface DigestMail {
  to: string;
  subject: string;
  text: string;
  /** The machine-readable attachment (`scanx-digest.json`). */
  json: string;
  count: number;
}

export const DIGEST_ATTACHMENT = "scanx-digest.json";

const LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Information" } as const;
const UNITS: Record<string, number> = { d: 86_400_000, h: 3_600_000, m: 60_000 };

/** `7d` / `36h` / `90m` → milliseconds; null for anything else. */
export function parseSince(text: string): number | null {
  const m = /^(\d+)([dhm])$/.exec(text.trim());
  if (!m || Number(m[1]) === 0) return null;
  return Number(m[1]) * UNITS[m[2]!]!;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const sortFindings = (list: OpenFinding[]) => [...list].sort(bySeverity);

/**
 * One mail per person (address compared case-insensitively) listing their open
 * findings grouped by project, most severe first. A finding belongs to the
 * committer of the scan that first found it, or its author when the committer is
 * a no-reply address (GitHub web-UI commits / merges). Findings without either
 * email, and people whose address is a no-reply pattern or outside the allowed
 * domains (when any are set), are skipped with a reason. `only` restricts the
 * run to that one person.
 */
export function buildDigests(findings: OpenFinding[], o: {
  skipRecipients: readonly string[]; allowedDomains: readonly string[]; only?: string; since: Date; now: Date; scanxVersion: string;
}): { mails: DigestMail[]; skipped: string[] } {
  const skipped: string[] = [];
  const byPerson = new Map<string, OpenFinding[]>();
  let unknown = 0;
  for (const f of findings) {
    // The scan's committer, or its author when the committer is a no-reply address (GitHub web-UI commits / merges).
    const to = ownerAddress(f.ownerEmail, f.authorEmail, o.skipRecipients)?.toLowerCase();
    if (!to) { unknown++; continue; }
    byPerson.set(to, [...(byPerson.get(to) ?? []), f]);
  }
  if (unknown > 0) skipped.push(`${plural(unknown, "open finding has", "open findings have")} no committer email`);
  const mails: DigestMail[] = [];
  for (const to of [...byPerson.keys()].sort()) {
    if (o.only !== undefined && to !== o.only.trim().toLowerCase()) continue;
    const pattern = skippedBy(to, o.skipRecipients);
    if (pattern) { skipped.push(`${to}: no-reply address (matches '${pattern}')`); continue; }
    if (o.allowedDomains.length > 0 && !emailDomainAllowed(to, o.allowedDomains)) {
      skipped.push(`${to}: outside queue.allowedEmailDomains`);
      continue;
    }
    mails.push(digestMail(to, byPerson.get(to)!, o));
  }
  return { mails, skipped };
}

function digestMail(to: string, list: OpenFinding[], o: { since: Date; now: Date; scanxVersion: string }): DigestMail {
  const byProject = new Map<string, OpenFinding[]>();
  for (const f of list) byProject.set(f.projectKey, [...(byProject.get(f.projectKey) ?? []), f]);
  const projects = [...byProject.keys()].sort();
  const counts = SEVERITY_ORDER.map((s) => `${LABEL[s]} ${list.filter((f) => f.severity === s).length}`).join(", ");
  const lines = [
    `scanx weekly digest for ${to}`,
    "",
    `Open findings you introduced: ${plural(list.length, "finding", "findings")} in ${plural(projects.length, "project", "projects")} (${counts})`,
    `Findings in scans since ${o.since.toISOString().slice(0, 10)}; each belongs to the committer of the scan that first found it (or its author, when the committer is a no-reply address such as a GitHub web-UI commit or merge).`,
  ];
  const json = { version: "1", recipient: to, generatedAt: o.now.toISOString(), since: o.since.toISOString(), projects: [] as unknown[] };
  for (const p of projects) {
    const items = sortFindings(byProject.get(p)!);
    const branches = [...new Set(items.map((f) => f.branch ?? "(no branch)"))].sort();
    lines.push("", `${p} (${branches.join(", ")})`,
      ...items.map((f) => `  ${f.severity.toUpperCase()} ${f.ruleId} ${f.file}:${f.startLine}  ${f.message}`));
    json.projects.push({
      project: p,
      findings: items.map((f) => ({
        fingerprint: f.fingerprint, severity: f.severity, ruleId: f.ruleId, file: f.file, startLine: f.startLine, message: f.message,
        branch: f.branch, firstSeenScanId: f.firstSeenScanId,
      })),
    });
  }
  lines.push("", `Attached: ${DIGEST_ATTACHMENT} (machine-readable)`, "", `-- scanx ${o.scanxVersion}`);
  return {
    to,
    subject: `scanx weekly digest: ${plural(list.length, "open finding", "open findings")} in ${plural(projects.length, "project", "projects")}`,
    text: lines.join("\n"),
    json: JSON.stringify(json, null, 2),
    count: list.length,
  };
}

/**
 * Builds and (unless `dryRun`) sends every person's digest. Never throws for a
 * mail problem: each is a line and counts in `failed`.
 */
export async function runDigest(o: {
  db: Db; config: ScanxConfig; env: Record<string, string | undefined>; sinceMs: number; dryRun: boolean; to?: string;
  now?: Date; scanxVersion: string;
}): Promise<{ lines: string[]; sent: number; failed: number }> {
  const now = o.now ?? new Date();
  const since = new Date(now.getTime() - o.sinceMs);
  const { mails, skipped } = buildDigests(await openFindings(o.db, { since }), {
    skipRecipients: o.config.email.skipRecipients, allowedDomains: o.config.queue.allowedEmailDomains,
    since, now, scanxVersion: o.scanxVersion, ...(o.to !== undefined ? { only: o.to } : {}),
  });
  const lines = skipped.map((s) => `skipped ${s}`);
  if (mails.length === 0) {
    lines.push(o.to !== undefined ? `no open findings for ${o.to}` : "no open findings to send");
    return { lines, sent: 0, failed: 0 };
  }
  if (o.dryRun) {
    for (const m of mails) lines.push(`would email ${m.to}: ${m.subject}`, ...m.text.split("\n").map((l) => `    ${l}`));
    return { lines, sent: 0, failed: 0 };
  }
  const r = resolveMailSettings(o.env);
  if ("error" in r) return { lines: [...lines, `digest not emailed: ${r.error}`], sent: 0, failed: mails.length };
  let sent = 0;
  let failed = 0;
  for (const m of mails) {
    try {
      await sendMail(r.settings, {
        to: m.to, subject: m.subject, text: m.text,
        attachments: [{ filename: DIGEST_ATTACHMENT, content: m.json, contentType: "application/json" }],
      }, o.config.email.timeoutMs);
      sent++;
      lines.push(`digest emailed to ${m.to} (${plural(m.count, "finding", "findings")})`);
    } catch (err) {
      failed++;
      lines.push(`digest not emailed to ${m.to}: ${maskUrl(maskSecret((err as Error)?.message ?? String(err), r.settings.password))}`);
    }
  }
  return { lines, sent, failed };
}
