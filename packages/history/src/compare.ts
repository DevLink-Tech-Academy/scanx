const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Fingerprint sets of two scans: `newFps` in `current` only, `fixedFps` in
 * `previous` only, `stillFps` in both. Each list is distinct and sorted.
 */
export function newAndFixed(
  current: Iterable<string>, previous: Iterable<string>,
): { newFps: string[]; fixedFps: string[]; stillFps: string[] } {
  const cur = new Set(current);
  const prev = new Set(previous);
  return {
    newFps: [...cur].filter((f) => !prev.has(f)).sort(cmp),
    fixedFps: [...prev].filter((f) => !cur.has(f)).sort(cmp),
    stillFps: [...cur].filter((f) => prev.has(f)).sort(cmp),
  };
}
