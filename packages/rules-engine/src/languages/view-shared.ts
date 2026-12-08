import type { MarkupContext, ViewSpan, VirtualView } from "./view-types.js";
import type { ViewRender } from "./types.js";

/**
 * Building blocks shared by the view executors (razor.ts, aspx.ts): the
 * line-preserving emitter, a light HTML tokenizer that knows the markup
 * context of a position, and C# lexing helpers (string literals, bracket
 * matching) for the code embedded in a view.
 */

/** Opens the synthetic method every view statement lands in (line 1, before the view's first character). */
export const WRAP_OPEN = "class __View { void __Render() { ";
export const WRAP_CLOSE = " }}";
/** Form helpers whose using-block is a form (MVC Razor and Web Forms view engines). */
export const FORM_CALL = /\b(?:Html|Ajax)\s*\.\s*Begin(?:Route)?Form\s*\(/;
/** A form helper call that submits with GET. */
export const GET_METHOD = /FormMethod\s*\.\s*Get\b|HttpMethod\s*=\s*"GET"/i;

/** Output buffer of a view's virtual code: view text copied, blanked, or synthetic text added. */
export class ViewEmitter {
  private parts: string[] = [];
  /** While positive, view code is blanked and synthetic code dropped (markup templates inside an expression). */
  muted = 0;
  constructor(private readonly src: string) {}
  /** Copies view code verbatim. */
  code(from: number, to: number): void {
    if (this.muted > 0) this.blank(from, to);
    else if (to > from) this.parts.push(this.src.slice(from, to));
  }
  /** Blanks view markup: every character but a line break becomes a space. */
  blank(from: number, to: number): void {
    if (to > from) this.parts.push(this.src.slice(from, to).replace(/[^\r\n]/g, " "));
  }
  /** Adds synthetic code (never a line break). */
  put(text: string): void { if (this.muted === 0) this.parts.push(text); }
  toString(): string { return this.parts.join(""); }
}

/** Stands for a view output inside an inline script's virtual JavaScript (an identifier, so the script parses). */
export const SCRIPT_PLACEHOLDER = "__razor_out";

/**
 * The virtual JavaScript file of a view's inline scripts: the view with every
 * character blanked (line breaks kept) except script content, and each view
 * output inside a script replaced by {@link SCRIPT_PLACEHOLDER}. Lines are the
 * view's; columns shift only where a placeholder differs in length from its output.
 */
export class ScriptEmitter {
  private readonly buf: string[];
  /** Some non-space script character was copied. */
  any = false;
  constructor(private readonly src: string) {
    this.buf = src.split("").map((c) => (c === "\n" || c === "\r" ? c : " "));
  }
  /** Copies the script character at `i`. */
  char(i: number): void {
    const c = this.src[i]!;
    this.buf[i] = c;
    if (!isSpace(c)) this.any = true;
  }
  /** A view output `[at, to)` inside a script: the placeholder, then the output's line breaks. */
  output(at: number, to: number): void {
    this.buf[at] = SCRIPT_PLACEHOLDER;
    // The placeholder covers the output's first characters; the rest stay as spaces so later
    // columns keep their view positions (an output shorter than the placeholder shifts them).
    let sameLine = true;
    for (let k = at + 1; k < to; k++) {
      const c = this.src[k]!;
      if (c === "\n" || c === "\r") { sameLine = false; this.buf[k] = c; continue; }
      this.buf[k] = sameLine && k - at < SCRIPT_PLACEHOLDER.length ? "" : " ";
    }
    this.any = true;
  }
  toString(): string { return this.buf.join(""); }
}

/** 1-based line and 0-based column of offsets in one source text. */
export class LineIndex {
  private starts: number[] = [0];
  constructor(src: string) {
    for (let i = 0; i < src.length; i++) if (src.charCodeAt(i) === 10) this.starts.push(i + 1);
  }
  at(offset: number): { line: number; column: number } {
    let lo = 0, hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.starts[mid]! <= offset) lo = mid; else hi = mid - 1;
    }
    return { line: lo + 1, column: offset - this.starts[lo]! };
  }
}

export const isIdentStart = (c: string | undefined): boolean => c !== undefined && /[A-Za-z_]/.test(c);
export const isIdentChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_]/.test(c);
/** Whitespace, including a UTF-8 byte-order mark (Visual Studio saves views with one). */
export const isSpace = (c: string | undefined): boolean => c === " " || c === "\t" || c === "\r" || c === "\n" || c === "\f" || c === "\uFEFF";
/** An MVC helper call other than Html.Raw: it encodes its own output (HtmlHelper, AjaxHelper, UrlHelper). */
export const ENCODING_HELPER = /^\s*(?:Html|Ajax|Url)\s*\.\s*(?!Raw\b)\w+/;
/** An Html.Raw call. */
export const RAW_HELPER = /^\s*Html\s*\.\s*Raw\s*\(/;

/**
 * Expressions whose value is already HTML, so `@x` / `<%: x %>` writes it without
 * encoding: Html.Raw, HtmlString / MvcHtmlString / MarkupString construction or cast,
 * an IHtmlContent / IHtmlString cast, and Json.Serialize (ASP.NET Core IJsonHelper).
 */
const RAW_FORMS = /^\s*(?:Html\s*\.\s*Raw\s*\(|new\s+(?:(?:System\.Web\.|Microsoft\.AspNetCore\.Html\.)?(?:Mvc)?HtmlString|MarkupString)\s*\(|(?:System\.Web\.Mvc\.)?MvcHtmlString\s*\.\s*Create\s*\(|\(\s*(?:MarkupString|IHtmlContent|IHtmlString)\s*\)|Json\s*\.\s*Serialize\s*\()/;

/** Top-level `cond ? a : b` of a C# expression, as its two branches; null when it is not one. */
function ternaryBranches(expr: string): [string, string] | null {
  let depth = 0, q = -1;
  for (let j = 0; j < expr.length;) {
    if (csStringAt(expr, j)) { j = skipCsString(expr, j); continue; }
    const c = expr[j]!;
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (depth === 0 && c === "?" && expr[j + 1] !== "?" && expr[j + 1] !== "." && expr[j + 1] !== "[" && expr[j - 1] !== "?") {
      if (q < 0) q = j;
    } else if (depth === 0 && c === ":" && q >= 0) return [expr.slice(q + 1, j), expr.slice(j + 1)];
    j++;
  }
  return null;
}

/** Whether an output expression writes a value that is already HTML (see {@link RAW_FORMS}), directly or as a ternary branch. */
export function isRawOutput(expr: string): boolean {
  let e = expr.trim();
  // Outer parentheses that enclose the whole expression (not a cast).
  while (e.startsWith("(") && matchCsClose(e, 0, "(", ")") === e.length - 1 && !RAW_FORMS.test(e)) e = e.slice(1, -1).trim();
  if (RAW_FORMS.test(e)) return true;
  const branches = ternaryBranches(e);
  return branches !== null && branches.some(isRawOutput);
}

/** Whether a C# string or char literal starts at `i` (`"`, `'`, `@"`, `$"`, `$@"`, `@$"`). */
export function csStringAt(s: string, i: number): boolean {
  const c = s[i];
  if (c === '"' || c === "'") return true;
  if (c !== "@" && c !== "$") return false;
  const d = s[i + 1];
  if (d === '"') return true;
  return (d === "@" || d === "$") && d !== c && s[i + 2] === '"';
}

/** Index just after the C# string / char literal starting at `i` (see {@link csStringAt}); never past the end. */
export function skipCsString(s: string, i: number): number {
  const n = s.length;
  let j = i, verbatim = false, interp = false;
  while (s[j] === "@" || s[j] === "$") { if (s[j] === "@") verbatim = true; else interp = true; j++; }
  if (s[j] === "'") {
    j++;
    while (j < n && s[j] !== "'" && s[j] !== "\n") j += s[j] === "\\" ? 2 : 1;
    return Math.min(j + 1, n);
  }
  if (s.startsWith('"""', j)) {
    let k = j;
    while (s[k] === '"') k++;
    const quotes = s.slice(j, k);
    const end = s.indexOf(quotes, k);
    return end < 0 ? n : end + quotes.length;
  }
  j++;
  while (j < n) {
    const c = s[j];
    if (c === '"') {
      if (verbatim && s[j + 1] === '"') { j += 2; continue; }
      return j + 1;
    }
    if (!verbatim && c === "\\") { j += 2; continue; }
    if (!verbatim && c === "\n") return j;
    if (interp && c === "{") {
      if (s[j + 1] === "{") { j += 2; continue; }
      const k = matchCsClose(s, j, "{", "}");
      if (k < 0) return n;
      j = k + 1;
      continue;
    }
    j++;
  }
  return n;
}

/**
 * Index of the bracket closing the one at `i` (`s[i] === open`) in C# code,
 * skipping string / char literals, comments, and whatever `skip` (index after
 * an embedded construct at `j`, or -1) passes over; -1 when it never closes.
 */
export function matchCsClose(s: string, i: number, open: string, close: string, skip?: (j: number) => number): number {
  const n = s.length;
  let depth = 0;
  for (let j = i; j < n;) {
    const c = s[j]!;
    if (csStringAt(s, j)) { j = skipCsString(s, j); continue; }
    const past = skip?.(j) ?? -1;
    if (past > j) { j = past; continue; }
    if (c === "/" && s[j + 1] === "/") { const e = s.indexOf("\n", j); j = e < 0 ? n : e; continue; }
    if (c === "/" && s[j + 1] === "*") { const e = s.indexOf("*/", j + 2); j = e < 0 ? n : e + 2; continue; }
    if (c === open) depth++;
    else if (c === close && --depth === 0) return j;
    j++;
  }
  return -1;
}

/** A start or end tag the tokenizer finished reading. */
export interface HtmlTag {
  name: string;
  closing: boolean;
  selfClosing: boolean;
  /** Lower-cased attribute names -> values (a value holding view output contains "\u0000"). */
  attrs: Record<string, string>;
  start: number;
  end: number;
}

/** Attributes whose value is a URL. */
const URL_ATTRIBUTES = new Set(["href", "src", "action", "formaction", "data-url", "poster", "background", "cite", "srcdoc"]);
/** Elements whose content is raw text (no markup inside). */
const RAW_TEXT = new Set(["script", "style"]);
/**
 * Script block types whose content is script (JavaScript, or JSON data a
 * `</script>` can still break out of). Any other type (`text/x-template`,
 * `text/x-kendo-tmpl`, `text/html`) holds markup templates, not code.
 */
const SCRIPT_TYPE = /^\s*(?:(?:text|application)\/(?:(?:x-)?(?:java|ecma)script|jsx|babel|json|ld\+json)|module|jsx)?\s*(?:;.*)?$/i;
/** Marks view output inside an attribute value. */
export const DYNAMIC = "\u0000";

type HtmlState = "text" | "tagName" | "inTag" | "attrName" | "afterAttrName" | "beforeValue" | "valueQ" | "valueU" | "comment" | "raw";

/**
 * A small, forgiving HTML tokenizer fed one markup character at a time (view
 * code is never fed). Knows the markup context of the current position.
 */
export class HtmlTracker {
  private state: HtmlState = "text";
  private tag: HtmlTag = { name: "", closing: false, selfClosing: false, attrs: {}, start: 0, end: 0 };
  private attr = "";
  private value = "";
  private quote = "";
  private rawName = "";
  /** Count of tags finished so far. */
  tagCount = 0;
  lastTag: HtmlTag | null = null;
  constructor(private readonly src: string, private readonly onTag?: (t: HtmlTag) => void) {}

  /** Position `i` (not yet fed) is script content: inside a JavaScript / JSON `<script>` block, not its end tag. */
  inScript(i: number): boolean {
    if (this.state !== "raw" || this.rawName !== "script") return false;
    const s = this.src;
    return !(s[i] === "<" && s[i + 1] === "/" && s.slice(i + 2, i + 8).toLowerCase() === "script");
  }

  /** Outside any tag (text or raw-text content). */
  inText(): boolean { return this.state === "text" || this.state === "raw" || this.state === "comment"; }
  /** Between attributes of a tag (where an attribute name may start). */
  atAttributeName(): boolean { return this.state === "inTag" || this.state === "afterAttrName"; }

  /** The markup context of the current position. */
  context(): { context: MarkupContext; attribute?: string; attrStart?: boolean } {
    switch (this.state) {
      case "raw": return { context: this.rawName === "style" ? "style" : "script" };
      case "valueQ": case "valueU": case "beforeValue": {
        const a = this.attr.toLowerCase();
        const v = this.value.trim().toLowerCase();
        const attrStart = this.value.trim() === "";
        if (v.startsWith("javascript:")) return { context: "script", attribute: a, attrStart };
        if (a.startsWith("on")) return { context: "event-attribute", attribute: a, attrStart };
        if (URL_ATTRIBUTES.has(a)) return { context: "url-attribute", attribute: a, attrStart };
        if (a === "style") return { context: "style", attribute: a, attrStart };
        return { context: "attribute", attribute: a, attrStart };
      }
      case "text": case "comment": return { context: "html" };
      default: return { context: "attribute" };
    }
  }

  /** View output was written at the current position (inside an attribute value it makes the value dynamic). */
  output(): void {
    if (this.state === "beforeValue") this.state = "valueU";
    if (this.state === "valueQ" || this.state === "valueU") this.value += DYNAMIC;
  }

  private endAttr(): void {
    if (this.attr !== "") this.tag.attrs[this.attr.toLowerCase()] = this.value;
    this.attr = ""; this.value = "";
  }

  private endTag(i: number): void {
    this.endAttr();
    this.tag.end = i + 1;
    const t = this.tag;
    const name = t.name.toLowerCase();
    this.state = "text";
    if (!t.closing && !t.selfClosing && RAW_TEXT.has(name) && !(name === "script" && !SCRIPT_TYPE.test(t.attrs.type ?? ""))) {
      this.state = "raw";
      this.rawName = name;
    }
    this.tagCount++;
    this.lastTag = t;
    this.onTag?.(t);
  }

  /** Feeds the markup character at `i`. */
  feed(i: number): void {
    const s = this.src, c = s[i]!;
    switch (this.state) {
      case "text":
        if (c === "<") {
          if (s.startsWith("!--", i + 1)) { this.state = "comment"; return; }
          const d = s[i + 1];
          if (d !== undefined && /[A-Za-z]/.test(d)) this.startTag(i, false);
          else if (d === "/" && /[A-Za-z]/.test(s[i + 2] ?? "")) this.startTag(i, true);
        }
        return;
      case "comment":
        if (c === ">" && s[i - 1] === "-" && s[i - 2] === "-") this.state = "text";
        return;
      case "raw":
        if (c === "<" && s[i + 1] === "/" && s.slice(i + 2, i + 2 + this.rawName.length).toLowerCase() === this.rawName) this.startTag(i, true);
        return;
      case "tagName":
        if (c === "/" && this.tag.name === "") return;
        if (/[A-Za-z0-9\-:.]/.test(c)) { this.tag.name += c; return; }
        if (c === ">") { this.endTag(i); return; }
        if (c === "/") { this.tag.selfClosing = true; this.state = "inTag"; return; }
        this.state = "inTag";
        return;
      case "inTag": case "afterAttrName":
        if (isSpace(c)) return;
        if (c === ">") { this.endTag(i); return; }
        if (c === "/") { this.tag.selfClosing = true; return; }
        if (c === "=" && this.state === "afterAttrName") { this.state = "beforeValue"; return; }
        if (this.state === "afterAttrName") this.endAttr();
        this.tag.selfClosing = false;
        this.attr = c; this.value = ""; this.state = "attrName";
        return;
      case "attrName":
        if (c === "=") { this.state = "beforeValue"; return; }
        if (isSpace(c)) { this.state = "afterAttrName"; return; }
        if (c === ">") { this.endTag(i); return; }
        if (c === "/") { this.endAttr(); this.tag.selfClosing = true; this.state = "inTag"; return; }
        this.attr += c;
        return;
      case "beforeValue":
        if (isSpace(c)) return;
        if (c === '"' || c === "'") { this.quote = c; this.state = "valueQ"; return; }
        if (c === ">") { this.endTag(i); return; }
        this.value = c; this.state = "valueU";
        return;
      case "valueQ":
        if (c === this.quote) { this.endAttr(); this.state = "inTag"; return; }
        this.value += c;
        return;
      case "valueU":
        if (isSpace(c)) { this.endAttr(); this.state = "inTag"; return; }
        if (c === ">") { this.endTag(i); return; }
        this.value += c;
        return;
    }
  }

  private startTag(i: number, closing: boolean): void {
    this.tag = { name: "", closing, selfClosing: false, attrs: {}, start: i, end: i };
    this.attr = ""; this.value = "";
    this.state = "tagName";
  }
}

/**
 * What emits an antiforgery token in a form body: the helper call (any receiver,
 * e.g. a custom `@Html.AntiForgeryTokenFor()`), the Blazor component, or the
 * hidden field written out by hand.
 */
const TOKEN_TEXT = /AntiForgeryToken\w*\s*\(|<AntiforgeryToken\b|__RequestVerificationToken/i;
/** Razor, HTML and Web Forms comments: their text is not the form's content. */
const VIEW_COMMENTS = /@\*[\s\S]*?\*@|<!--[\s\S]*?-->|<%--[\s\S]*?--%>/g;
const hasTokenText = (body: string): boolean => TOKEN_TEXT.test(body.replace(VIEW_COMMENTS, " "));

/**
 * The `form` span of a `<form>` start tag: method (HTML default GET), whether the
 * body carries an antiforgery token, whether it is a tag-helper (asp-*) form or a
 * Web Forms server form.
 */
export function formTagSpan(src: string, t: HtmlTag, lines: LineIndex, context: MarkupContext): ViewSpan {
  const close = src.toLowerCase().indexOf("</form", t.end);
  const body = src.slice(t.end, close < 0 ? src.length : close);
  const method = t.attrs.method === undefined ? "get" : t.attrs.method.includes(DYNAMIC) ? "post" : t.attrs.method.trim().toLowerCase();
  const antiforgery = t.attrs["asp-antiforgery"]?.trim().toLowerCase();
  const tagHelper = antiforgery !== "false" && Object.keys(t.attrs).some((a) => a.startsWith("asp-")) && coreFormGetsToken(src.slice(t.start, t.end));
  const { line, column } = lines.at(t.start);
  return {
    kind: "form", text: src.slice(t.start, t.end), line, column, context,
    data: {
      method: method === "" ? "get" : method,
      hasToken: antiforgery === "true" || hasTokenText(body),
      partials: partialNames(body),
      tagHelper,
      webForms: (t.attrs.runat ?? "").trim().toLowerCase() === "server",
    },
  };
}

/** Whether a form body (the code block of a BeginForm using-statement) carries a token. */
export const bodyHasToken = hasTokenText;

/** A partial view rendered by name: `Html.Partial("x")`, `Html.RenderPartial("x")` (and the Async forms), `<partial name="x" />`. */
const PARTIAL_CALL = /\bHtml\s*\.\s*(?:Render)?Partial(?:Async)?\s*\(\s*@?"([^"]+)"|<partial\b[^>]*?\bname\s*=\s*["']([^"']+)["']/gi;

/** Names of the partial views a piece of view text renders (comments ignored). */
export function partialNames(text: string): string[] {
  const out: string[] = [];
  for (const m of text.replace(VIEW_COMMENTS, " ").matchAll(PARTIAL_CALL)) out.push((m[1] ?? m[2])!);
  return out;
}

/** Whether any text of the view (comments ignored) emits an antiforgery token. */
export const viewHasToken = hasTokenText;

/**
 * What EMITS a token into the page (for layout / partial crediting): the helper call, the
 * Blazor component, or a hidden input — not script that only reads one (`$('input[name=
 * "__RequestVerificationToken"]').val()` in an AJAX setup).
 */
const TOKEN_EMIT = /AntiForgeryToken\w*\s*\(|<AntiforgeryToken\b|<input\b[^>]*\bname\s*=\s*["']?__RequestVerificationToken/i;
const SCRIPT_BODIES = /(<script\b[^>]*>)[\s\S]*?(<\/script\s*>)/gi;
const emitsTokenText = (text: string): boolean => TOKEN_EMIT.test(text.replace(VIEW_COMMENTS, " ").replace(SCRIPT_BODIES, "$1$2"));

/** A tag-helper form that switches its token off. */
export const ANTIFORGERY_OFF = /\basp-antiforgery\s*=\s*["']?\s*false/i;

/** A plain HTML `action` attribute on a form start tag (not `asp-action`, `formaction`, `data-action`). */
const HTML_ACTION = /\saction\s*=/i;
/** FormTagHelper routing attributes. */
const ASP_ROUTING = /\sasp-(?:action|controller|area|page|page-handler|route|route-[\w-]+|all-route-data|fragment|host|protocol)\s*=/i;

/**
 * Whether ASP.NET Core's FormTagHelper adds the antiforgery token to this form by
 * itself: a `<form>` with a plain `action` attribute and no asp-* routing is used
 * "like a normal form tag" and gets none (unless `asp-antiforgery="true"`, which
 * the span already records as a token); one with routing attributes or no action
 * does. `asp-antiforgery="false"` switches it off. A `Html.BeginForm` span (not a
 * tag) is kept as a token-emitting helper in a Core view.
 */
export function coreFormGetsToken(formText: string): boolean {
  if (ANTIFORGERY_OFF.test(formText)) return false;
  if (!/^\s*<form\b/i.test(formText)) return true;
  return !HTML_ACTION.test(formText) || ASP_ROUTING.test(formText);
}

/**
 * Executor facts about one view (`VirtualView.info`) that {@link linkViews} joins
 * across the project's views: its layout (`undefined`: not set by the view,
 * `null`: explicitly none), whether it emits a token anywhere, whether it adds
 * tag helpers (a `_ViewImports` file), and the partials it renders anywhere.
 */
export interface ViewInfo {
  layout?: string | null;
  token: boolean;
  tagHelpers: boolean;
  partials: string[];
  /** A token emitted OUTSIDE the view's own forms (a page-wide token, e.g. for AJAX headers). */
  looseToken: boolean;
  /** Partials rendered outside the view's own forms. */
  loosePartials: string[];
}

const blankOut = (t: string): string => t.replace(/[^\r\n]/g, " ");

/**
 * The view text with its own forms' bodies blanked (`<form>…</form>`, and the
 * code block of a `using (Html.BeginForm(…)) { … }`): what the page emits outside them.
 */
export function outsideForms(src: string): string {
  let out = src.replace(/<form\b[\s\S]*?<\/form\s*>/gi, blankOut);
  const call = new RegExp(FORM_CALL.source, "g");
  for (let m = call.exec(out); m; m = call.exec(out)) {
    const paren = m.index + m[0].length - 1;
    const endCall = matchCsClose(out, paren, "(", ")");
    if (endCall < 0) continue;
    let j = endCall + 1;
    while (j < out.length && (isSpace(out[j]) || out[j] === ")")) j++;
    if (out[j] !== "{") continue;
    const close = matchCsClose(out, j, "{", "}");
    if (close < 0) continue;
    out = out.slice(0, j) + blankOut(out.slice(j, close + 1)) + out.slice(close + 1);
  }
  return out;
}

/** The {@link ViewInfo} token / partial facts of a view's text (comments already removed). */
export function tokenInfo(text: string): Pick<ViewInfo, "token" | "partials" | "looseToken" | "loosePartials"> {
  const loose = outsideForms(text);
  return { token: emitsTokenText(text), partials: partialNames(text), looseToken: emitsTokenText(loose), loosePartials: partialNames(loose) };
}

/** View start / imports files: applied to every view of their folder subtree. */
const VIEW_START = "_ViewStart";
const VIEW_IMPORTS = "_ViewImports";
/** Folders MVC searches for a view / layout / partial named without a path. */
const SHARED_DIRS = ["Shared", "Views/Shared"];
/** View file extensions (a name written without one takes its referrer's). */
const VIEW_EXT = /\.(?:cshtml|razor|aspx|ascx|master)$/i;

const dirOf = (p: string): string => { const k = p.lastIndexOf("/"); return k < 0 ? "" : p.slice(0, k); };
const extOf = (p: string): string => /\.[A-Za-z]+$/.exec(p)?.[0] ?? "";
const joinPath = (dir: string, rel: string): string => {
  const parts = dir === "" ? [] : dir.split("/");
  for (const seg of rel.split("/")) {
    if (seg === "..") parts.pop();
    else if (seg !== "." && seg !== "") parts.push(seg);
  }
  return parts.join("/");
};
/** `dir` and each of its ancestors, nearest first, ending with the root (""). */
export function ancestorDirs(dir: string): string[] {
  const out = [dir];
  for (let d = dir; d !== ""; ) { d = dirOf(d); out.push(d); }
  return out;
}
export { dirOf, joinPath };

/** Lower-cased path -> path, per project view map. */
const lowerIndex = new WeakMap<object, Map<string, string>>();
export function lookupPath(views: ReadonlyMap<string, unknown>, path: string): string | null {
  let ix = lowerIndex.get(views);
  if (!ix) { ix = new Map([...views.keys()].map((k) => [k.toLowerCase(), k])); lowerIndex.set(views, ix); }
  return ix.get(path.toLowerCase()) ?? null;
}

/** The project view a layout / partial name written in `from` refers to, or null. */
export function resolveViewName(name: string, from: string, views: ReadonlyMap<string, unknown>): string | null {
  const file = VIEW_EXT.test(name) ? name : name + extOf(from);
  if (/^~?\//.test(file)) {
    // App-relative: the project root is the nearest ancestor of the referrer that holds the file.
    const rest = file.replace(/^~?\/+/, "");
    for (const a of ancestorDirs(dirOf(from))) {
      const hit = lookupPath(views, joinPath(a, rest));
      if (hit) return hit;
    }
    return null;
  }
  if (file.includes("/")) return lookupPath(views, joinPath(dirOf(from), file));
  const own = lookupPath(views, joinPath(dirOf(from), file));
  if (own) return own;
  for (const a of ancestorDirs(dirOf(from)))
    for (const shared of SHARED_DIRS) {
      const hit = lookupPath(views, joinPath(a, `${shared}/${file}`));
      if (hit) return hit;
    }
  return null;
}

/**
 * MVC view location for a controller render (`LanguageSupport.view.renderTargets`):
 * a page model's own view file; an app-relative path; else, from the controller
 * file's folder upwards (the project root), `[Areas/<area>/]Views/<controller>/<name>`
 * then `.../Views/Shared/<name>`, for each of the executor's extensions. First hit wins.
 */
export function renderTargetsFor(exts: readonly string[]) {
  return (render: ViewRender, from: string, views: ReadonlyMap<string, unknown>): string[] => {
    if (render.page) { const hit = lookupPath(views, render.view); return hit ? [hit] : []; }
    const names = (n: string): string[] => (VIEW_EXT.test(n) ? [n] : exts.map((e) => n + e));
    if (/^~?\//.test(render.view)) {
      const rest = render.view.replace(/^~?\/+/, "");
      for (const a of ancestorDirs(dirOf(from)))
        for (const c of names(rest)) { const hit = lookupPath(views, joinPath(a, c)); if (hit) return [hit]; }
      return [];
    }
    // MVC's search: [Areas/<a>/Views/<controller>, Areas/<a>/Views/Shared,] Views/<controller> (no area
    // only), Views/Shared — under the controller's project: the nearest ancestor folder holding views.
    const own = render.controller ? [render.controller] : [];
    const places: [string, string[]][] = render.area
      ? [[`Areas/${render.area}/Views`, [...own, "Shared"]], ["Views", ["Shared"]]]
      : [["Views", [...own, "Shared"]]];
    const roots = viewRoots(views);
    for (const a of ancestorDirs(dirOf(from))) {
      if (!roots.has(a)) continue;
      // The controller's own project: it sits in that root's Controllers / Areas folder.
      const rel = a === "" ? from : from.slice(a.length + 1);
      if (!/^(?:Controllers|Areas)\//i.test(rel)) continue;
      for (const [b, folders] of places)
        for (const f of folders)
          for (const c of names(render.view)) {
            const hit = lookupPath(views, joinPath(a, `${b}/${f}/${c}`));
            if (hit) return [hit];
          }
      return [];
    }
    return [];
  };
}

/** Folders holding a `Views/` or `Areas/` folder of the project's views (MVC project roots), per view map. */
const rootIndex = new WeakMap<object, Set<string>>();
function viewRoots(views: ReadonlyMap<string, unknown>): Set<string> {
  let roots = rootIndex.get(views);
  if (!roots) {
    roots = new Set();
    for (const k of views.keys()) {
      const segs = k.split("/");
      const at = segs.findIndex((s, i) => i < segs.length - 1 && /^(?:Views|Areas)$/i.test(s));
      if (at >= 0) roots.add(segs.slice(0, at).join("/"));
    }
    rootIndex.set(views, roots);
  }
  return roots;
}

/** The project views a view renders as partials (`LanguageSupport.view.partialTargets`). */
export function partialTargets(file: string, vv: VirtualView, views: ReadonlyMap<string, unknown>): string[] {
  const info = vv.info as ViewInfo | undefined;
  return (info?.partials ?? []).flatMap((p) => { const t = resolveViewName(p, file, views); return t ? [t] : []; });
}

const infoOf = (vv: VirtualView | undefined): ViewInfo | undefined => vv?.info as ViewInfo | undefined;
const baseName = (p: string): string => p.slice(p.lastIndexOf("/") + 1);

/**
 * The layout a view renders in: its own `Layout` / master page, else (for a view
 * whose name does not start with `_`, i.e. not a partial or layout) the nearest
 * `_ViewStart` that sets one.
 */
function layoutOf(file: string, views: ReadonlyMap<string, VirtualView>): string | null {
  let layout = infoOf(views.get(file))?.layout;
  let from = file;
  if (layout === undefined && !baseName(file).startsWith("_")) {
    for (const a of ancestorDirs(dirOf(file))) {
      const start = lookupPath(views, joinPath(a, VIEW_START + extOf(file)));
      const l = start ? infoOf(views.get(start))?.layout : undefined;
      if (l !== undefined) { layout = l; from = start!; break; }
    }
  }
  return layout ? resolveViewName(layout, from, views) : null;
}

/**
 * Whether rendering `file` emits a token: itself, a partial it renders, or its
 * layout (cycles cut). `loose`: only a token outside the file's own forms counts
 * (a layout's token inside its logout form does not protect the view's form).
 */
function emitsToken(file: string | null, views: ReadonlyMap<string, VirtualView>, seen: Set<string>, loose: boolean): boolean {
  if (file === null || seen.has(file)) return false;
  seen.add(file);
  const info = infoOf(views.get(file));
  if (!info) return false;
  if (loose ? info.looseToken : info.token) return true;
  return (loose ? info.loosePartials : info.partials).some((p) => emitsToken(resolveViewName(p, file, views), views, seen, loose))
    || emitsToken(layoutOf(file, views), views, seen, true);
}

/**
 * Adjusts a view's form spans from the rest of the project (`LanguageSupport.view.link`):
 * a form without a token is covered when a partial rendered inside it, or the view's
 * layout chain, emits one; an ancestor `_ViewImports` adding tag helpers makes the
 * view ASP.NET Core (forms get the token automatically unless switched off).
 */
export function linkViews(file: string, vv: VirtualView, views: ReadonlyMap<string, VirtualView>): void {
  const forms = vv.spans.filter((s) => s.kind === "form" && s.data);
  if (forms.length === 0) return;
  const core = ancestorDirs(dirOf(file)).some((a) => {
    const imports = lookupPath(views, joinPath(a, VIEW_IMPORTS + extOf(file)));
    return imports !== null && infoOf(views.get(imports))?.tagHelpers === true;
  });
  let layoutToken: boolean | undefined;
  for (const f of forms) {
    const d = f.data!;
    if (core && d.tagHelper !== true && d.webForms !== true && coreFormGetsToken(f.text)) d.tagHelper = true;
    if (d.hasToken === true) continue;
    const partials = Array.isArray(d.partials) ? (d.partials as string[]) : [];
    if (partials.some((p) => emitsToken(resolveViewName(p, file, views), views, new Set([file]), false))) { d.hasToken = true; continue; }
    layoutToken ??= emitsToken(layoutOf(file, views), views, new Set([file]), true);
    if (layoutToken) d.hasToken = true;
  }
}
