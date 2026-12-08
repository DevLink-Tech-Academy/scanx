/**
 * The width of the tier-2 dispatch fan-out a finding was reached through, read
 * from `finding.metadata.dispatch.candidates` (set by the sast linker). The
 * metadata is untyped `unknown` at this layer, so this is a minimal runtime
 * shape check: anything but a positive integer means "not a fan-out finding".
 */
export function dispatchCandidates(metadata: Record<string, unknown> | undefined): number | undefined {
  const d = metadata?.dispatch;
  if (!d || typeof d !== "object") return undefined;
  const n = (d as Record<string, unknown>).candidates;
  return typeof n === "number" && Number.isInteger(n) && n > 0 ? n : undefined;
}
