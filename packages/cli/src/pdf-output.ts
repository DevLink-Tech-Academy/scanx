import { readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { renderPdf, type PdfReportMeta, type PdfStatus, type ScanReport } from "@scanx-sec/reporters";
import { diffScans, previousScanId, type Db } from "@scanx-sec/history";

/** A PDF is binary: it goes to a file, never to the terminal. */
export const PDF_NEEDS_OUTPUT = "--format pdf needs --output <file>";

/** The PDF could not be written — a usage problem (bad path), not a scanner crash. */
export class PdfWriteError extends Error {}

/**
 * Reads a finding's source line from the scanned tree (paths are relative to
 * `rootDir`), one read per file; anything outside the root or unreadable is null.
 */
export function sourceLineReader(rootDir: string): (file: string, line: number) => string | null {
  const cache = new Map<string, string[] | null>();
  return (file, line) => {
    const abs = resolve(rootDir, file);
    const rel = relative(rootDir, abs);
    if (rel.startsWith("..") || isAbsolute(rel)) return null;
    if (!cache.has(abs)) {
      try { cache.set(abs, readFileSync(abs, "utf8").split(/\r?\n/)); } catch { cache.set(abs, null); }
    }
    return cache.get(abs)?.[line - 1] ?? null;
  };
}

/** New / fixed findings of a recorded scan against the previous scan of its branch. */
export async function scanStatus(db: Db, scanId: number): Promise<PdfStatus> {
  const previous = await previousScanId(db, scanId);
  if (previous === null) return { previousScanId: null, newFingerprints: [], fixed: [] };
  const d = await diffScans(db, scanId, previous);
  return { previousScanId: previous, newFingerprints: d.newFindings.map((f) => f.fingerprint), fixed: d.fixedFindings };
}

/** Renders the report as a PDF at `output`; returns the line to print. */
export async function writePdfReport(report: ScanReport, meta: PdfReportMeta, output: string): Promise<string> {
  return writePdfFile(await renderPdf(report, meta), output);
}

/** Writes a rendered PDF to `output`; returns the line to print. */
export function writePdfFile(pdf: Buffer, output: string): string {
  try {
    writeFileSync(output, pdf);
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    throw new PdfWriteError(`cannot write PDF report to ${output}: ${e.code ?? e.message}`);
  }
  return `scanx: PDF report written to ${output}`;
}
