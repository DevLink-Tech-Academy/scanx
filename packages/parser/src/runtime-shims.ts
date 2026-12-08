/**
 * C library functions that grammar `.wasm` files import but the pinned
 * web-tree-sitter 0.20.8 runtime does not export.
 *
 * The runtime links each grammar against its own exports. A name it cannot
 * resolve becomes a stub that faults ("Cannot read properties of undefined
 * (reading 'apply')") on the FIRST CALL, not at load, so a grammar loads fine
 * and then fails only on the input that reaches that code path:
 *   - ruby's scanner calls `iswupper` for every constant (`User`, `ActiveRecord`),
 *     so every real Ruby file faulted;
 *   - php's scanner calls `iswxdigit` for a `\x` / `\u{…}` escape in a
 *     double-quoted string or heredoc, so those PHP files faulted;
 *   - `__assert_fail` (python, php, ruby, yaml) and a libc++ length error (yaml)
 *     are reached only on a scanner's internal error path.
 *
 * Before resolving a name to a stub, the runtime looks it up on the Module
 * object, which `Parser.init(options)` merges `options` into, under its
 * asm.js-mangled name (a leading `_`). These are those definitions. They are
 * runtime-level (libc), not language-specific: any grammar may import them.
 * `test/runtime-shims.test.ts` fails when a mapped grammar imports a function
 * that neither the runtime nor this table provides.
 */

/** Not a valid code point: never a character of any class. */
const isCodePoint = (c: number): boolean => Number.isInteger(c) && c >= 0 && c <= 0x10ffff;

/** musl `iswupper`: an upper-case letter (Unicode case mapping), as a C int. */
export function iswupper(c: number): number {
  if (!isCodePoint(c)) return 0;
  const s = String.fromCodePoint(c);
  return s !== s.toLowerCase() && s === s.toUpperCase() ? 1 : 0;
}

/** musl `iswxdigit`: ASCII hexadecimal digits only, as a C int. */
export function iswxdigit(c: number): number {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66) ? 1 : 0;
}

/**
 * A grammar's internal error path: throw, so `ParserPool.parse` degrades that
 * one file to null instead of the runtime continuing in an undefined state.
 */
function grammarFault(what: string): () => never {
  return () => { throw new Error(`grammar runtime fault: ${what}`); };
}

/** C symbol name → implementation. */
export const RUNTIME_SHIMS: Readonly<Record<string, (...args: number[]) => number>> = {
  iswupper,
  iswxdigit,
  __assert_fail: grammarFault("assertion failed"),
  _ZNKSt3__220__vector_base_commonILb1EE20__throw_length_errorEv: grammarFault("vector length error"),
};

/** `RUNTIME_SHIMS` keyed the way the runtime looks them up on its Module (`_` + name). */
export function runtimeShimOptions(): Record<string, (...args: number[]) => number> {
  return Object.fromEntries(Object.entries(RUNTIME_SHIMS).map(([name, fn]) => [`_${name}`, fn]));
}
