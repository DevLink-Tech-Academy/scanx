import type { TsNode } from "../ast.js";
import type { DeclarationWrapper } from "./types.js";

/**
 * The deepest node whose range is EXACTLY [start, end): descends through
 * every child that covers the span, remembering the last exact fit. A leaf
 * is only chosen when nothing else fits: csharp's `[X]` attribute and its
 * name identifier share a span, and the pattern must be the attribute, not
 * every identifier spelled `X`. Null when no node fits (the pattern did not
 * round-trip).
 */
export function nodeAtSpan(root: TsNode, start: number, end: number): TsNode | null {
  let best: TsNode | null = null;
  let n: TsNode | undefined = root;
  while (n) {
    if (n.startIndex === start && n.endIndex === end && (!best || n.namedChildCount > 0)) best = n;
    n = n.namedChildren.find((c) => c.startIndex <= start && c.endIndex >= end);
  }
  return best;
}

/**
 * A {@link DeclarationWrapper} from executor-supplied text: the pattern is
 * embedded between `prelude` and `epilogue`, and its root is the deepest
 * node spanning `inner(text)` — the whole trimmed text by default, or a
 * sub-span (e.g. an attribute without its list brackets).
 */
export function spanWrapper(
  when: RegExp,
  prelude: string,
  epilogue: string,
  inner: (text: string) => [number, number] = (t) => [0, t.length],
): DeclarationWrapper {
  return {
    when,
    wrap: (patternText) => {
      const code = patternText.trim();
      const [a, b] = inner(code);
      return { source: prelude + code + epilogue, patternStart: prelude.length + a, patternEnd: prelude.length + b };
    },
    unwrap: (root, start, end) => nodeAtSpan(root, start, end),
  };
}
