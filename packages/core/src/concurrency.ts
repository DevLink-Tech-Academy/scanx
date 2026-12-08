/**
 * Maps `items` through `fn` with at most `limit` calls in flight at once,
 * returning the results in INPUT order (not completion order).
 *
 * This is a worker pool over a shared index cursor, not a batcher: a single slow
 * item cannot stall the other workers, which keep pulling the next index as soon
 * as they are free. Analyzers use it so one huge file does not serialize a scan.
 *
 * `limit` is clamped to `[1, items.length]` — a limit of 0 or less would spawn no
 * workers and hang forever, which is the one failure mode this helper must not have.
 *
 * Rejection semantics mirror `Promise.all`: the returned promise rejects with the
 * first error, while already-started calls run to completion. Callers that must
 * not lose the other results (every analyzer here) catch inside `fn` instead.
 */
export async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  if (items.length === 0) return results;
  const workers = Math.max(1, Math.min(Math.trunc(limit), items.length));
  let cursor = 0;
  const worker = async (): Promise<void> => {
    for (let i = cursor++; i < items.length; i = cursor++) {
      results[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: workers }, () => worker()));
  return results;
}
