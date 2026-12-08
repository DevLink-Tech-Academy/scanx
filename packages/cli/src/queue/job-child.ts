/**
 * The scan child of `scanx worker` (forked by `forkJobRunner`): receives one
 * job's scan options over IPC, runs the scan with this process's (allowlisted)
 * environment, and reports `{ exitCode, scanId, stderr, error }` back.
 */
import { runScan } from "../scan.js";
import { jobNotes, type ChildMessage, type ScanJobOptions } from "./job-runner.js";

/** The fatal message of a scan's JSON / console output. */
function scanError(output: string): string {
  try {
    const m = (JSON.parse(output) as { error?: { message?: string } }).error?.message;
    if (m) return m;
  } catch { /* not JSON */ }
  return output.split(/\r?\n/)[0]?.slice(0, 500) ?? "";
}


process.once("message", (msg: { options: ScanJobOptions }) => {
  void (async () => {
    let reply: ChildMessage;
    try {
      const r = await runScan({ ...msg.options, env: process.env });
      const notes = jobNotes(r.output, r.stderr, r.email?.stderr ?? []);
      reply = {
        exitCode: r.exitCode, stderr: r.stderr, ...(r.scanId !== undefined ? { scanId: r.scanId } : {}),
        ...(r.exitCode === 2 ? { error: scanError(r.output) } : {}), ...(r.email ? { email: r.email.outcome } : {}),
        ...(notes.length > 0 ? { notes } : {}),
      };
    } catch (err) {
      reply = { exitCode: 2, stderr: [], error: (err as Error)?.message ?? String(err) };
    }
    process.send!(reply, () => process.exit(0));
  })();
});
