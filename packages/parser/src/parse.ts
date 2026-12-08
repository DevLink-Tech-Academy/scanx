import { createRequire } from "node:module";
import Parser from "web-tree-sitter";
import { TEXT_LANGUAGES, VIEW_LANGUAGES, type LanguageId } from "./languages.js";
import { runtimeShimOptions } from "./runtime-shims.js";

type Language = Parser.Language;
type Tree = Parser.Tree;

const require = createRequire(import.meta.url);

// Present under node_modules/tree-sitter-wasms/out (tree-sitter-wasms@0.1.13).
// Null: a language with no grammar of its own (text and view languages).
const GRAMMAR_FILES: Record<LanguageId, string | null> = {
  typescript: "tree-sitter-typescript.wasm",
  tsx: "tree-sitter-tsx.wasm",
  javascript: "tree-sitter-javascript.wasm",
  python: "tree-sitter-python.wasm",
  java: "tree-sitter-java.wasm",
  kotlin: "tree-sitter-kotlin.wasm",
  csharp: "tree-sitter-c_sharp.wasm",
  php: "tree-sitter-php.wasm",
  go: "tree-sitter-go.wasm",
  // Needs `iswupper`, which the pinned runtime lacks: provided by runtime-shims.ts.
  ruby: "tree-sitter-ruby.wasm",
  yaml: "tree-sitter-yaml.wasm",
  json: "tree-sitter-json.wasm",
  toml: "tree-sitter-toml.wasm",
  // A text language (see TEXT_LANGUAGES): available, never parsed.
  dockerfile: null,
  xml: null,
  properties: null,
  // A view language (see VIEW_LANGUAGES): available, parsed as its host language by the rules engine.
  razor: null,
  aspx: null,
};

/** The grammar `.wasm` file names this build loads (for the runtime-import guard test). */
export function mappedGrammarFiles(): string[] {
  return Object.values(GRAMMAR_FILES).filter((f): f is string => f !== null);
}

/**
 * Memoized init promise, not a boolean: concurrent callers must await the same
 * `Parser.init()` rather than each racing ahead on a half-initialized runtime.
 */
let initPromise: Promise<void> | null = null;

/**
 * Grammar loads run one at a time, process-wide. web-tree-sitter 0.20.8 links
 * every grammar into one shared WASM module; on Linux, java and json loaded
 * concurrently with yaml failed ("bad export type for
 * `tree_sitter_yaml_external_scanner_create`") and were reported unavailable,
 * so their files went unscanned.
 */
let loadQueue: Promise<unknown> = Promise.resolve();

/**
 * Whether a language's grammar can be used: `unmapped` is by design (no wasm
 * for it in this build); `failed` is unexpected (a mapped grammar,
 * or the runtime itself, failed to load) and carries the error message.
 */
export type GrammarStatus = { status: "ok" } | { status: "unmapped" } | { status: "failed"; error: string };

export class ParserPool {
  /** Caches the load PROMISE, so concurrent requests for one grammar share a load. */
  private languages = new Map<LanguageId, Promise<Language | null>>();
  /** Why a mapped grammar's load failed, by language. */
  private loadErrors = new Map<LanguageId, string>();
  private parser: Parser | null = null;

  private async ensureInit(): Promise<Parser> {
    // A failed init is not cached: the next caller gets a fresh attempt.
    // The shims supply libc functions some grammars import but the runtime lacks (runtime-shims.ts).
    initPromise ??= Parser.init(runtimeShimOptions()).catch((err: unknown) => { initPromise = null; throw err; });
    await initPromise;
    this.parser ??= new Parser();
    return this.parser;
  }

  private loadLanguage(id: LanguageId): Promise<Language | null> {
    const cached = this.languages.get(id);
    if (cached) return cached;
    const file = GRAMMAR_FILES[id];
    const pending = loadQueue.then(async (): Promise<Language | null> => {
      if (!file) return null;
      try {
        return await Parser.Language.load(require.resolve(`tree-sitter-wasms/out/${file}`));
      } catch (err) {
        this.loadErrors.set(id, loadErrorMessage(err));
        return null; // grammar unavailable: caller degrades gracefully
      }
    });
    loadQueue = pending;
    this.languages.set(id, pending);
    return pending;
  }

  /**
   * True if `language`'s grammar can actually be loaded in this build — false
   * for a language with no wasm mapping or
   * one whose load fails for any other reason. Never throws: callers use this
   * to decide whether to scan a language's files at all, so a fault here must
   * degrade to "unavailable" rather than aborting the caller.
   */
  async grammarAvailable(lang: LanguageId): Promise<boolean> {
    if (TEXT_LANGUAGES.has(lang) || VIEW_LANGUAGES.has(lang)) return true;
    try {
      await this.ensureInit();
      return (await this.loadLanguage(lang)) !== null;
    } catch {
      return false;
    }
  }

  /**
   * Like grammarAvailable, but tells a language with no grammar by design
   * (`unmapped`) from one whose grammar failed to load (`failed`, with the
   * error). Never throws.
   */
  async grammarStatus(lang: LanguageId): Promise<GrammarStatus> {
    if (TEXT_LANGUAGES.has(lang) || VIEW_LANGUAGES.has(lang)) return { status: "ok" };
    if (!GRAMMAR_FILES[lang]) return { status: "unmapped" };
    try {
      await this.ensureInit();
      if ((await this.loadLanguage(lang)) !== null) return { status: "ok" };
      return { status: "failed", error: this.loadErrors.get(lang) ?? "unknown error" };
    } catch (err) {
      return { status: "failed", error: loadErrorMessage(err) };
    }
  }

  /**
   * True if `type` is a named node type of `lang`'s loaded grammar. False for a
   * text or view language, an unmapped language or a grammar that failed to
   * load. Never throws. Executors use it to check that every node type they
   * quote exists, so a grammar upgrade that renames one fails loudly.
   *
   * An empty (or otherwise falsy) `type` is false: the grammar's symbol table
   * resolves `""` to a hidden symbol. Hidden SUPERTYPES (`_expression`) DO
   * report true, because they are named symbols of the grammar even though no
   * parsed node ever carries that type; never quote one as a node type.
   */
  async hasNodeType(lang: LanguageId, type: string): Promise<boolean> {
    if (!type) return false;
    if (TEXT_LANGUAGES.has(lang) || VIEW_LANGUAGES.has(lang)) return false;
    try {
      await this.ensureInit();
      const language = await this.loadLanguage(lang);
      if (language === null) return false;
      // web-tree-sitter 0.20.8 returns null (not the 0 its typings imply) for an unknown type.
      const id: number | null = language.idForNodeType(type, true);
      return typeof id === "number" && id !== 0;
    } catch {
      return false;
    }
  }

  /**
   * Returns null when the grammar is unavailable, and also null if the parse
   * itself faults inside the WASM runtime (never throws for that case either —
   * see runtime-shims.ts for the faults a grammar's missing imports used to cause).
   *
   * OWNERSHIP: the returned Tree is owned by the caller and holds WASM memory
   * that the JS garbage collector will not reclaim. Call `tree.delete()` when
   * finished with it. The Tree must not outlive `dispose()` on this pool.
   */
  async parse(language: LanguageId, source: string): Promise<Tree | null> {
    const parser = await this.ensureInit();
    const lang = await this.loadLanguage(language);
    if (!lang) return null;
    // INVARIANT: no `await` between setLanguage and parse. The pool shares one
    // Parser, which holds a single language at a time; suspending here would let
    // a concurrent caller retarget it mid-parse.
    parser.setLanguage(lang);
    try {
      return parser.parse(source);
    } catch {
      return null; // engine fault on this grammar/input: caller degrades gracefully
    }
  }

  /**
   * Releases the underlying parser and cached grammars. Idempotent. Any Tree
   * previously returned by `parse` must already have been deleted by its owner.
   */
  dispose(): void {
    this.parser?.delete();
    this.parser = null;
    this.languages.clear();
    this.loadErrors.clear();
  }
}

function loadErrorMessage(err: unknown): string {
  return (err as Error)?.message || String(err);
}

export type { Tree };
