import type { LanguageSupport } from "./types.js";
import { CONFIG_BASE } from "./config-base.js";
import type { ViewSpan, VirtualView } from "./view-types.js";
import {
  coreFormGetsToken, HtmlTracker, LineIndex, ScriptEmitter, linkViews, partialNames, partialTargets, renderTargetsFor, tokenInfo, viewHasToken, type ViewInfo, ViewEmitter, bodyHasToken, isRawOutput, csStringAt, formTagSpan, isIdentChar, isIdentStart, isSpace,
  matchCsClose, skipCsString, WRAP_CLOSE, WRAP_OPEN, FORM_CALL, GET_METHOD, type HtmlTag,
} from "./view-shared.js";

/**
 * ASP.NET Razor views (`.cshtml`, Blazor `.razor`). No Razor grammar exists for
 * the pinned tree-sitter, so this executor pre-processes a view into C#
 * (see {@link razorToVirtual}) and the engine runs the C# rules over it.
 */

/** Statement keywords that open a code block after `@`. */
const CONTROL = new Set(["if", "for", "foreach", "while", "switch", "using", "try", "lock", "do"]);
/** Keywords that continue a statement after its block closes. */
const CONTINUATION = new Set(["else", "catch", "finally"]);
/** Keywords whose header is a parenthesised expression. */
const HEADED = new Set(["if", "for", "foreach", "while", "switch", "using", "lock", "catch"]);
/** Line directives: blanked (`@page` is also recorded). */
const DIRECTIVES = new Set([
  "model", "using", "inject", "inherits", "page", "layout", "addTagHelper", "removeTagHelper", "tagHelperPrefix",
  "namespace", "attribute", "implements", "preservewhitespace", "rendermode", "typeparam",
]);
/** Blocks whose body is class members, not statements. */
const MEMBER_BLOCKS = new Set(["code", "functions"]);
/** HTML elements with no end tag. */
const VOID_ELEMENTS = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr", "!doctype"]);
/** An output that writes its value unencoded. */
const RAW_CALL = /^\s*Html\s*\.\s*Raw\s*\(/;
/** ASP.NET Core markers in a view: `@inject` / `@addTagHelper` directives or an `asp-*` tag-helper attribute. */
const CORE_VIEW = /^\s*@(?:inject|addTagHelper)\b|<[A-Za-z][^<>]*\sasp-[a-z]/im;
/** `Layout = "x"` / `Layout = null` in a view's code. */
const LAYOUT_SET = /(?:^|[^.\w])Layout\s*=\s*(?:(null)\b|@?"([^"]*)")/g;
/** `@addTagHelper` (a `_ViewImports` file makes its folder subtree ASP.NET Core). */
const ADD_TAG_HELPER = /^\s*@addTagHelper\b/m;
/** Razor and HTML comments: their text is not the view's. */
const VIEW_COMMENTS = /@\*[\s\S]*?\*@|<!--[\s\S]*?-->/g;
/** Blazor directive attributes: markup attribute names, not output. */
const BLAZOR_ATTRIBUTE = /^(?:on[a-z]+|bind|ref|key|attributes|formname|rendermode|preventDefault|stopPropagation)$/;
/** Previous significant code character after which `<tag` starts markup (a statement boundary). */
const STATEMENT_END = "{};:";

class RazorScanner {
  private i = 0;
  private readonly n: number;
  private readonly out: ViewEmitter;
  private readonly lines: LineIndex;
  private readonly html: HtmlTracker;
  private readonly js: ScriptEmitter;
  readonly spans: ViewSpan[] = [];
  readonly problems: string[] = [];
  private members = 0;

  constructor(private readonly src: string) {
    this.n = src.length;
    this.out = new ViewEmitter(src);
    this.lines = new LineIndex(src);
    this.js = new ScriptEmitter(src);
    this.html = new HtmlTracker(src, (t) => this.onTag(t));
  }

  run(): VirtualView {
    this.out.put(WRAP_OPEN);
    this.markup(() => false);
    this.out.put(WRAP_CLOSE);
    // ASP.NET Core (a Razor Page, or a view using tag helpers / @inject): its forms go
    // through the form tag helper, which emits the token (and page handlers validate
    // it) — unless a form switches it off. MVC 5 views have none of these markers.
    if (this.spans.some((s) => s.kind === "directive" && s.data?.name === "page") || CORE_VIEW.test(this.src))
      for (const s of this.spans)
        if (s.kind === "form" && s.data && coreFormGetsToken(s.text)) s.data.tagHelper = true;
    return {
      code: this.out.toString(), spans: this.spans, problems: this.problems, info: this.info(),
      ...(this.js.any ? { embedded: [{ lang: "javascript" as const, code: this.js.toString() }] } : {}),
    };
  }

  /** Layout, token and tag-helper facts {@link linkViews} joins across the project's views. */
  private info(): ViewInfo {
    const text = this.src.replace(VIEW_COMMENTS, " ");
    // The layout assignment(s) of the view's code, C# comments ignored. Several different
    // values (a conditional layout) credit none.
    const code = text.replace(/\/\*[\s\S]*?\*\/|(^|[^:"'\/])\/\/[^\n]*/g, "$1");
    const values = new Set([...code.matchAll(LAYOUT_SET)].map((m) => (m[1] ? null : m[2]!)));
    return {
      ...(values.size === 1 ? { layout: [...values][0]! } : values.size > 1 ? { layout: null } : {}),
      tagHelpers: ADD_TAG_HELPER.test(text), ...tokenInfo(text),
    };
  }

  private onTag(t: HtmlTag): void {
    if (!t.closing && t.name.toLowerCase() === "form") this.spans.push(formTagSpan(this.src, t, this.lines, "html"));
  }

  private problem(at: number, what: string): void {
    this.problems.push(`${what} at line ${this.lines.at(at).line}`);
  }

  /** One markup character: blanked and fed to the HTML tokenizer. */
  private markupChar(): void {
    this.out.blank(this.i, this.i + 1);
    if (this.html.inScript(this.i)) this.js.char(this.i);
    this.html.feed(this.i);
    this.i++;
  }

  /** Markup up to `stop` (checked before each character) or the end of the view. */
  private markup(stop: () => boolean): boolean {
    while (this.i < this.n) {
      if (stop()) return true;
      if (this.src[this.i] === "@") this.transition();
      else this.markupChar();
    }
    return false;
  }

  /** Index of the first non-space character at or after `j`. */
  private skipWs(j: number): number {
    while (j < this.n && isSpace(this.src[j])) j++;
    return j;
  }

  private identEnd(j: number): number {
    while (isIdentChar(this.src[j])) j++;
    return j;
  }

  /** Whether `@` at `at` is the first non-space character of its line. */
  private startsLine(at: number): boolean {
    for (let j = at - 1; j >= 0; j--) {
      const c = this.src[j];
      if (c === "\n") return true;
      if (!isSpace(c)) return false;
    }
    return true;
  }

  /** `@` in markup. */
  private transition(): void {
    const s = this.src, at = this.i, nx = s[at + 1];
    const literal = (len: number) => { for (let k = 0; k < len && this.i < this.n; k++) this.markupChar(); };
    if (nx === "@") return literal(2);
    if (at > 0 && /[A-Za-z0-9]/.test(s[at - 1]!) && isIdentChar(nx)) return literal(1); // an email address
    if (nx === "*") return this.comment();
    if (nx === "(") {
      const close = this.close(at + 1, "(", ")");
      if (close < 0) { this.problem(at, "unclosed '@('"); return literal(1); }
      this.output(at, at + 2, close, close + 1);
      return;
    }
    if (nx === "{") {
      const ctx = this.html.context().context;
      this.out.blank(at, at + 1);
      this.i = at + 1;
      const close = this.codeBlock();
      const { line, column } = this.lines.at(at);
      this.spans.push({ kind: "block", text: s.slice(at + 2, close < 0 ? this.n : close).trim(), line, column, context: ctx });
      return;
    }
    if (!isIdentStart(nx)) return literal(1);
    const wEnd = this.identEnd(at + 1);
    const word = s.slice(at + 1, wEnd);
    // Blazor directive attributes (`<button @onclick="...">`) are attribute names.
    if (this.html.atAttributeName() && BLAZOR_ATTRIBUTE.test(word)) return literal(1);
    const next = s[this.skipWs(wEnd)];
    if (CONTROL.has(word) && !(word === "using" && next !== "(")) return this.control(at);
    if (MEMBER_BLOCKS.has(word) && next === "{") return this.memberBlock(at, this.skipWs(wEnd));
    if (word === "section" && this.startsLine(at)) return this.section(at);
    if (word === "helper" && this.startsLine(at)) return this.helper(at, wEnd);
    if (DIRECTIVES.has(word) && this.startsLine(at)) return this.directive(at, word);
    this.implicit(at);
  }

  private comment(): void {
    const end = this.src.indexOf("*@", this.i + 2);
    const to = end < 0 ? this.n : end + 2;
    this.out.blank(this.i, to);
    this.i = to;
  }

  private span(kind: ViewSpan["kind"], at: number, text: string, data?: Record<string, unknown>): ViewSpan {
    const { line, column } = this.lines.at(at);
    const ctx = this.html.context();
    const span: ViewSpan = { kind, text, line, column, context: ctx.context };
    if (ctx.attribute !== undefined) span.attribute = ctx.attribute;
    const d = { ...(ctx.attribute !== undefined ? { attrStart: ctx.attrStart } : {}), ...data };
    if (Object.keys(d).length > 0) span.data = d;
    this.spans.push(span);
    return span;
  }

  /** An output expression `src[from, to)` written by the `@` at `at`; `after` is where markup resumes. */
  private output(at: number, from: number, to: number, after: number): void {
    const expr = this.src.slice(from, to);
    const call = RAW_CALL.test(expr);
    const raw = call || isRawOutput(expr);
    this.span(raw ? "raw" : "encoded", at, expr.trim());
    if (this.html.inScript(at)) this.js.output(at, after);
    this.html.output();
    this.out.blank(at, from);
    this.out.put(call ? "" : "__out(");
    this.copyCode(from, to);
    this.out.put(call ? ";" : ");");
    this.out.blank(to, after);
    this.i = after;
  }

  /** `@a.b(c)[d]`, `@await x.Y()`: an identifier chain with balanced calls and indexers. */
  private implicit(at: number): void {
    const s = this.src;
    let j = this.identEnd(at + 1);
    if (s.slice(at + 1, j) === "await" && s[j] === " " && isIdentStart(s[this.skipWs(j)])) j = this.identEnd(this.skipWs(j));
    for (;;) {
      const c = s[j];
      if (c === "(" || c === "[") {
        const k = this.close(j, c, c === "(" ? ")" : "]");
        if (k < 0) break;
        j = k + 1;
      } else if (c === "." && isIdentStart(s[j + 1])) j = this.identEnd(j + 1);
      else if ((c === "?" || c === "!") && s[j + 1] === "." && isIdentStart(s[j + 2])) j = this.identEnd(j + 2);
      else break;
    }
    this.output(at, at + 1, j, j);
  }

  /** A line directive (`@model X`, `@page "/x"`): blanked to the end of the line. */
  private directive(at: number, word: string): void {
    let end = this.src.indexOf("\n", at);
    if (end < 0) end = this.n;
    if (word === "page") this.span("directive", at, this.src.slice(at + 1, end).trim(), { name: "page", attrs: {} });
    this.out.blank(at, end);
    this.i = end;
  }

  /** `@if (...) { ... } else { ... }` and the other statement keywords. */
  private control(at: number): void {
    const s = this.src;
    this.out.blank(at, at + 1);
    let j = at + 1;
    let first = true;
    for (;;) {
      const kwEnd = this.identEnd(j);
      const kw = s.slice(j, kwEnd);
      this.out.code(j, kwEnd);
      j = kwEnd;
      let header = "";
      const headed = HEADED.has(kw) || (kw === "else" && s.slice(this.skipWs(j), this.identEnd(this.skipWs(j))) === "if");
      if (kw === "else" && headed) {
        const ifStart = this.skipWs(j);
        this.out.code(j, ifStart + 2);
        j = ifStart + 2;
      }
      if (headed) {
        const p = this.skipWs(j);
        if (s[p] === "(") {
          const close = this.close(p, "(", ")");
          if (close < 0) { this.problem(at, `unclosed '(' after '@${kw}'`); this.out.blank(j, this.n); this.i = this.n; return; }
          header = s.slice(p, close + 1);
          this.copyCode(j, close + 1);
          j = close + 1;
        }
      }
      const open = this.skipWs(j);
      if (s[open] !== "{") {
        // A statement without a block (Razor needs one for markup): resume markup after the header.
        this.i = j;
        return;
      }
      this.out.code(j, open);
      this.i = open;
      const close = this.codeBlock();
      if (close < 0) return;
      if (first && kw === "using" && FORM_CALL.test(header)) {
        const { line, column } = this.lines.at(at);
        this.spans.push({
          kind: "form", text: header.slice(1, -1).trim(), line, column, context: this.html.context().context,
          data: { method: GET_METHOD.test(header) ? "get" : "post", hasToken: bodyHasToken(s.slice(open, close)), tagHelper: false, webForms: false, partials: partialNames(s.slice(open, close)) },
        });
      }
      first = false;
      // Continuation: `else`, `catch`, `finally`, or the `while (...)` of a do-loop.
      const k = this.skipWs(this.i);
      const nextWord = s.slice(k, this.identEnd(k));
      if (CONTINUATION.has(nextWord) || (kw === "do" && nextWord === "while")) {
        this.out.code(this.i, k);
        j = k;
        if (nextWord === "while") {
          const p = this.skipWs(k + 5);
          const pc = s[p] === "(" ? this.close(p, "(", ")") : -1;
          if (pc < 0) { this.i = k; return; }
          let end = pc + 1;
          const semi = this.skipWs(end);
          if (s[semi] === ";") end = semi + 1;
          this.out.code(k, end);
          this.i = end;
          return;
        }
        continue;
      }
      return;
    }
  }

  /**
   * A C# code block: `this.i` is at its `{`. Copies code, handles markup
   * inside it, and leaves `this.i` after the matching `}`. Returns the `}`
   * index, or -1 when the block never closes (a problem; the rest is blanked).
   */
  private codeBlock(copyBraces = true): number {
    const s = this.src, openAt = this.i;
    if (copyBraces) this.out.code(this.i, this.i + 1); else this.out.blank(this.i, this.i + 1);
    this.i++;
    let depth = 1;
    let prev = "{";
    while (this.i < this.n) {
      const j = this.i, c = s[j]!;
      if (csStringAt(s, j)) {
        const e = skipCsString(s, j);
        this.out.code(j, e);
        this.i = e; prev = '"';
        continue;
      }
      if (c === "/" && s[j + 1] === "/") {
        let e = s.indexOf("\n", j);
        if (e < 0) e = this.n;
        this.out.code(j, e); this.i = e;
        continue;
      }
      if (c === "/" && s[j + 1] === "*") {
        const e0 = s.indexOf("*/", j + 2);
        const e = e0 < 0 ? this.n : e0 + 2;
        this.out.code(j, e); this.i = e;
        continue;
      }
      if (c === "{") depth++;
      if (c === "}" && --depth === 0) {
        if (copyBraces) this.out.code(j, j + 1); else this.out.blank(j, j + 1);
        this.i = j + 1;
        return j;
      }
      if (c === "@") {
        const nx = s[j + 1];
        if (nx === ":") { this.out.blank(j, j + 2); this.i = j + 2; this.markupLine(); prev = ";"; continue; }
        if (nx === "*") { this.comment(); continue; }
        if (nx === "<") {
          const statement = STATEMENT_END.includes(prev);
          this.out.blank(j, j + 1);
          if (!statement) { this.out.put("null"); this.out.muted++; }
          this.i = j + 1;
          this.element();
          if (!statement) { this.out.muted--; prev = "l"; } else prev = ";";
          continue;
        }
        if (nx === "(" && STATEMENT_END.includes(prev)) {
          const close = this.close(j + 1, "(", ")");
          if (close > 0) { this.output(j, j + 2, close, close + 1); prev = ";"; continue; }
        }
        if (isIdentStart(nx)) {
          const w = s.slice(j + 1, this.identEnd(j + 1));
          if (w === "helper" && this.startsLine(j)) { this.helper(j, this.identEnd(j + 1)); prev = "}"; continue; }
          if (CONTROL.has(w) || STATEMENT_END.includes(prev)) {
            // `@if` inside a block is the statement itself; `@x` at a statement start is an output.
            if (CONTROL.has(w)) { this.out.blank(j, j + 1); this.i = j + 1; continue; }
            this.implicit(j); prev = ";"; continue;
          }
        }
      }
      if (c === "<" && STATEMENT_END.includes(prev) && /[A-Za-z!]/.test(s[j + 1] ?? "")) {
        this.element();
        prev = ";";
        continue;
      }
      if (!isSpace(c)) prev = c;
      this.out.code(j, j + 1);
      this.i = j + 1;
    }
    this.problem(openAt, "unclosed '{'");
    return -1;
  }

  /** The bracket closing the one at `j` in view code, passing over markup templates (`@<p>...</p>`). */
  private close(j: number, open: string, close: string): number {
    return matchCsClose(this.src, j, open, close, (k) => {
      if (this.src[k] !== "@") return -1;
      if (this.src[k + 1] === "<") return this.templateEnd(k + 1);
      if (this.src[k + 1] === "*") { const e = this.src.indexOf("*@", k + 2); return e < 0 ? this.n : e + 2; }
      return -1;
    });
  }

  /** Index after the markup element starting at `lt` (a plain-text scan by tag-name nesting). */
  private templateEnd(lt: number): number {
    const s = this.src;
    let nameEnd = lt + 1;
    while (/[A-Za-z0-9\-:.]/.test(s[nameEnd] ?? "")) nameEnd++;
    const name = s.slice(lt + 1, nameEnd).toLowerCase();
    const gtAfter = (k: number) => { const g = s.indexOf(">", k); return g < 0 ? this.n : g + 1; };
    if (name === "") return -1;
    if (VOID_ELEMENTS.has(name)) return gtAfter(lt);
    const re = new RegExp(`<(/?)${name.replace(/[.\-]/g, "\\$&")}(?![A-Za-z0-9\\-:.])`, "gi");
    re.lastIndex = lt;
    let depth = 0;
    for (let m = re.exec(s); m; m = re.exec(s)) {
      if (m[1] === "/") { if (--depth === 0) return gtAfter(m.index); }
      else depth++;
    }
    return this.n;
  }

  /** Copies view code `[from, to)`, turning each markup template (`@<p>...</p>`) into `null` (its outputs still recorded). */
  private copyCode(from: number, to: number): void {
    const s = this.src;
    let last = from;
    for (let k = from; k < to;) {
      if (csStringAt(s, k)) { k = skipCsString(s, k); continue; }
      if (s[k] === "@" && s[k + 1] === "*") {
        const e = s.indexOf("*@", k + 2);
        const past = Math.min(e < 0 ? this.n : e + 2, to);
        this.out.code(last, k);
        this.out.blank(k, past);
        k = last = past;
        continue;
      }
      if (s[k] === "@" && s[k + 1] === "<") {
        this.out.code(last, k);
        this.out.blank(k, k + 1);
        this.out.put("null");
        this.i = k + 1;
        this.out.muted++;
        this.element();
        this.out.muted--;
        k = last = Math.min(this.i, to);
        continue;
      }
      k++;
    }
    this.out.code(last, to);
  }

  /** `@:` markup to the end of the line. */
  private markupLine(): void {
    this.markup(() => this.src[this.i] === "\n" || this.src[this.i] === "\r");
  }

  /** A markup element inside code (`this.i` at its `<`), through its matching end tag. */
  private element(): void {
    const s = this.src, lt = this.i;
    let nameEnd = lt + 1;
    while (/[A-Za-z0-9\-:.!]/.test(s[nameEnd] ?? "")) nameEnd++;
    const name = s.slice(lt + 1, nameEnd).toLowerCase();
    if (name.startsWith("!")) {
      // A comment or declaration: markup through its end.
      const endMark = s.startsWith("<!--", lt) ? "-->" : ">";
      const e = s.indexOf(endMark, lt);
      const to = e < 0 ? this.n : e + endMark.length;
      while (this.i < to) this.markupChar();
      return;
    }
    if (name === "text") {
      const gt = s.indexOf(">", lt);
      const openEnd = gt < 0 ? this.n : gt + 1;
      this.out.blank(lt, openEnd);
      this.i = openEnd;
      const lower = s.toLowerCase();
      this.markup(() => lower.startsWith("</text", this.i));
      if (this.i < this.n) {
        const e = s.indexOf(">", this.i);
        const to = e < 0 ? this.n : e + 1;
        this.out.blank(this.i, to);
        this.i = to;
      }
      return;
    }
    const tagsBefore = this.html.tagCount;
    let depth = 0;
    let started = false;
    const isTagAt = (j: number, closing: boolean): boolean => {
      const k = j + (closing ? 2 : 1);
      if (closing && s[j + 1] !== "/") return false;
      return s.slice(k, k + name.length).toLowerCase() === name && !/[A-Za-z0-9\-:.]/.test(s[k + name.length] ?? "");
    };
    while (this.i < this.n) {
      const j = this.i;
      if (s[j] === "<" && this.html.inText()) {
        if (isTagAt(j, true)) {
          depth--;
          if (depth <= 0) {
            const tagsAt = this.html.tagCount;
            while (this.i < this.n && this.html.tagCount === tagsAt) this.markupChar();
            return;
          }
        } else if (isTagAt(j, false)) depth++;
      }
      if (s[j] === "@") this.transition();
      else this.markupChar();
      if (!started && this.html.tagCount > tagsBefore) {
        started = true;
        const t = this.html.lastTag!;
        if (t.selfClosing || VOID_ELEMENTS.has(name) || t.closing) return;
      }
    }
  }

  /** `@section Name { markup }`: the body is markup up to the balancing `}`. */
  private section(at: number): void {
    const s = this.src;
    const open = s.indexOf("{", at);
    const eol = s.indexOf("\n", at);
    if (open < 0 || (eol >= 0 && open > eol && s.slice(eol, open).trim() !== "")) { this.directive(at, "section"); return; }
    this.out.blank(at, open + 1);
    this.i = open + 1;
    let depth = 0;
    const closed = this.markup(() => {
      const c = s[this.i];
      if (!this.html.inText()) return false;
      if (c === "{") depth++;
      else if (c === "}") { if (depth === 0) return true; depth--; }
      return false;
    });
    if (!closed) { this.problem(at, "unclosed '@section'"); return; }
    this.out.blank(this.i, this.i + 1);
    this.i++;
  }

  /** `@helper Name(params) { ... }` (MVC 5): a local function. */
  private helper(at: number, wEnd: number): void {
    const s = this.src;
    const nameAt = this.skipWs(wEnd);
    const p = this.identEnd(nameAt);
    const close = s[p] === "(" ? this.close(p, "(", ")") : -1;
    const open = close < 0 ? -1 : this.skipWs(close + 1);
    if (close < 0 || s[open] !== "{") { this.directive(at, "helper"); return; }
    this.out.blank(at, nameAt);
    this.out.put("void ");
    this.out.code(nameAt, open);
    this.i = open;
    this.codeBlock();
  }

  /** `@functions { members }` / `@code { members }`: closes the render method around the members. */
  private memberBlock(at: number, open: number): void {
    this.out.blank(at, open);
    this.out.put("} class __M" + this.members + " ");
    this.i = open;
    const close = this.codeBlock();
    if (close < 0) return;
    this.out.put(" void __R" + this.members++ + "() {");
  }
}

/** Pre-processes a Razor view into line-identical C# plus its output / form / directive spans. */
export function razorToVirtual(source: string): VirtualView {
  return new RazorScanner(source).run();
}

/** A view executor: no code model of its own; the C# executor serves its virtual code. */
export const razorSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["razor"],
  view: { host: "csharp", toVirtual: razorToVirtual, embeds: ["javascript"], link: linkViews, partialTargets, renderTargets: renderTargetsFor([".cshtml"]) },
};
