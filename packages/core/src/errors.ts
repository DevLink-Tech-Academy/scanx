/**
 * A thrown value as one line of text, never empty for a real error: its
 * message; else an AggregateError's inner messages (Node's connect to
 * `localhost` tries ::1 and 127.0.0.1 and throws one with an empty message);
 * else its `code` (ECONNREFUSED); else String(err).
 */
export function errorMessage(err: unknown): string {
  const e = err as { message?: unknown; errors?: unknown; code?: unknown } | null | undefined;
  if (typeof e?.message === "string" && e.message) return e.message;
  if (Array.isArray(e?.errors)) {
    const inner = e.errors.map(errorMessage).filter(Boolean);
    if (inner.length > 0) return inner.join("; ");
  }
  if (typeof e?.code === "string" && e.code) return e.code;
  return String(err);
}
