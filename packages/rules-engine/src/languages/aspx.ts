import type { LanguageSupport } from "./types.js";
import { CONFIG_BASE } from "./config-base.js";
import type { ViewSpan, VirtualView } from "./view-types.js";
import {
  ENCODING_HELPER, FORM_CALL, GET_METHOD, RAW_HELPER, HtmlTracker, LineIndex, ScriptEmitter, ViewEmitter, WRAP_CLOSE, WRAP_OPEN, bodyHasToken, csStringAt,
  formTagSpan, isRawOutput, linkViews, partialNames, partialTargets, renderTargetsFor, tokenInfo, skipCsString, viewHasToken, type ViewInfo,
} from "./view-shared.js";

/**
 * ASP.NET Web Forms pages, user controls and master pages (`.aspx`, `.ascx`,
 * `.master`) — also the MVC WebForms view engine. Pre-processed into C# (see
 * {@link aspxToVirtual}); the engine runs the C# rules over it.
 */

/** `<%X ... %>` code nuggets by their marker character. */
const NUGGETS: Record<string, { kind: "raw" | "encoded" | "bind"; open: string }> = {
  "=": { kind: "raw", open: "Response.Write(" },
  ":": { kind: "encoded", open: "__out(" },
  "#": { kind: "bind", open: "__bind(" },
};
/** `<%#: ... %>` (ASP.NET 4.5 encoded data binding). */
const ENCODED_BIND = "#:";
/** Directive attributes: `name="v"`, `name='v'`, `name=v`. */
const DIRECTIVE_ATTR = /([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'%>]+))/g;
/** A server-side script block: its body is class members. */
const SERVER_SCRIPT = /^<script\b[^>]*\brunat\s*=\s*["']?server\b[^>]*>/i;

interface OpenBrace { form?: { at: number; header: string; bodyFrom: number } }

class AspxScanner {
  private i = 0;
  private readonly n: number;
  private readonly out: ViewEmitter;
  private readonly lines: LineIndex;
  private readonly html: HtmlTracker;
  private readonly js: ScriptEmitter;
  readonly spans: ViewSpan[] = [];
  readonly problems: string[] = [];
  private braces: OpenBrace[] = [];
  private members = 0;
  /** The nugget that opened the outermost unclosed brace. */
  private openedAt = 0;
  private readonly lower: string;

  constructor(private readonly src: string) {
    this.n = src.length;
    this.lower = src.toLowerCase();
    this.out = new ViewEmitter(src);
    this.lines = new LineIndex(src);
    this.js = new ScriptEmitter(src);
    this.html = new HtmlTracker(src, (t) => {
      if (!t.closing && t.name.toLowerCase() === "form") this.spans.push(formTagSpan(src, t, this.lines, "html"));
    });
  }

  private problem(at: number, what: string): void {
    this.problems.push(`${what} at line ${this.lines.at(at).line}`);
  }

  private span(kind: ViewSpan["kind"], at: number, text: string, data?: Record<string, unknown>): void {
    const { line, column } = this.lines.at(at);
    const ctx = this.html.context();
    const span: ViewSpan = { kind, text, line, column, context: ctx.context };
    if (ctx.attribute !== undefined) span.attribute = ctx.attribute;
    const d = { ...(ctx.attribute !== undefined ? { attrStart: ctx.attrStart } : {}), ...data };
    if (Object.keys(d).length > 0) span.data = d;
    this.spans.push(span);
  }

  /** Index of the `%>` closing the nugget whose code starts at `from` (C# strings skipped), or -1. */
  private nuggetEnd(from: number): number {
    const s = this.src;
    for (let j = from; j < this.n;) {
      if (s[j] === "%" && s[j + 1] === ">") return j;
      if (csStringAt(s, j) && s[j] !== "'") { j = skipCsString(s, j); continue; }
      j++;
    }
    return -1;
  }

  run(): VirtualView {
    const s = this.src;
    this.out.put(WRAP_OPEN);
    while (this.i < this.n) {
      const at = this.i;
      if (s.startsWith("<%--", at)) {
        const e = s.indexOf("--%>", at + 4);
        const to = e < 0 ? this.n : e + 4;
        this.out.blank(at, to);
        this.i = to;
      } else if (s.startsWith("<%", at)) {
        this.nugget(at);
      } else if (this.html.inText() && s[at] === "<" && this.lower.startsWith("<script", at) && SERVER_SCRIPT.test(s.slice(at, s.indexOf(">", at) + 1))) {
        this.serverScript(at);
      } else {
        this.out.blank(at, at + 1);
        if (this.html.inScript(at)) this.js.char(at);
        this.html.feed(at);
        this.i++;
      }
    }
    if (this.braces.length > 0) this.problem(this.openedAt, "unclosed '{' in <% %> code");
    this.out.put(WRAP_CLOSE);
    const directive = this.spans.find((d) => d.kind === "directive" && /^(?:page|control|master)$/.test(String(d.data?.name)));
    const master = (directive?.data?.attrs as Record<string, string> | undefined)?.masterpagefile;
    const info: ViewInfo = { ...(master ? { layout: master } : {}), tagHelpers: false, ...tokenInfo(s.replace(/<%--[\s\S]*?--%>|<!--[\s\S]*?-->/g, " ")) };
    return {
      code: this.out.toString(), spans: this.spans, problems: this.problems, info,
      ...(this.js.any ? { embedded: [{ lang: "javascript" as const, code: this.js.toString() }] } : {}),
    };
  }

  private nugget(at: number): void {
    const s = this.src;
    const marker = s[at + 2] ?? "";
    const end = this.nuggetEnd(at + 2);
    if (end < 0) {
      this.problem(at, "unclosed '<%'");
      this.out.blank(at, this.n);
      this.i = this.n;
      return;
    }
    const after = end + 2;
    if (marker === "@") {
      const body = s.slice(at + 3, end);
      const name = (/^\s*([\w:.]+)/.exec(body)?.[1] ?? "").toLowerCase();
      const attrs: Record<string, string> = {};
      for (const m of body.matchAll(DIRECTIVE_ATTR)) attrs[m[1]!.toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
      this.span("directive", at, body.trim(), { name, attrs });
      this.out.blank(at, after);
      this.i = after;
      return;
    }
    if (marker === "$") { this.out.blank(at, after); this.i = after; return; } // expression builder
    const encodedBind = s.startsWith(ENCODED_BIND, at + 2);
    const nug = encodedBind ? NUGGETS[":"]! : NUGGETS[marker];
    if (nug) {
      const from = at + 2 + (encodedBind ? 2 : 1);
      // `<%: x %>` does not encode a value that is already HTML (HtmlString, IHtmlString).
      const kind = encodedBind ? "bind" : nug.kind === "encoded" && isRawOutput(s.slice(from, end)) ? "raw" : nug.kind;
      this.span(kind, at, s.slice(from, end).trim(), kind === "bind" ? { encoded: encodedBind } : undefined);
      if (this.html.inScript(at)) this.js.output(at, after);
      this.html.output();
      const [a, b] = this.trimmed(from, end);
      this.out.blank(at, a);
      // `<%= Html.Raw(x) %>` stays the Html.Raw call and an MVC helper is encoded output;
      // only other raw output is Response.Write (so C# sinks see exactly one call).
      const expr = s.slice(a, b);
      const bare = kind === "raw" && RAW_HELPER.test(expr);
      const open = encodedBind ? NUGGETS["#"]!.open : kind === "raw" && ENCODING_HELPER.test(expr) ? NUGGETS[":"]!.open : nug.open;
      this.out.put(bare ? "" : open);
      this.out.code(a, b);
      this.out.put(bare ? ";" : ");");
      this.out.blank(b, after);
      this.i = after;
      return;
    }
    // A statement nugget.
    const [a, b] = this.trimmed(at + 2, end);
    this.out.blank(at, a);
    this.statement(at, a, b);
    if (b > a && !/[;{}]$/.test(s.slice(a, b))) this.out.put(";");
    this.out.blank(b, after);
    this.i = after;
  }

  /** `[from, to)` without leading / trailing whitespace. */
  private trimmed(from: number, to: number): [number, number] {
    while (from < to && /\s/.test(this.src[from]!)) from++;
    while (to > from && /\s/.test(this.src[to - 1]!)) to--;
    return [from, to];
  }

  /** Copies statement code, tracking braces so a `using (Html.BeginForm())` block becomes a form span. */
  private statement(at: number, from: number, to: number): void {
    const s = this.src;
    let j = from;
    while (j < to) {
      if (csStringAt(s, j)) { j = skipCsString(s, j); continue; }
      const c = s[j];
      if (c === "{") {
        if (this.braces.length === 0) this.openedAt = at;
        const head = s.slice(from, j);
        const entry: OpenBrace = {};
        if (/\busing\s*\(/.test(head) && FORM_CALL.test(head)) entry.form = { at, header: head.trim(), bodyFrom: j + 1 };
        this.braces.push(entry);
      } else if (c === "}") {
        const open = this.braces.pop();
        if (open === undefined) this.problem(at, "stray '}' in <% %> code");
        else if (open.form) {
          const { line, column } = this.lines.at(open.form.at);
          this.spans.push({
            kind: "form", text: open.form.header, line, column, context: "html",
            data: {
              method: GET_METHOD.test(open.form.header) ? "get" : "post",
              hasToken: bodyHasToken(s.slice(open.form.bodyFrom, at)),
              partials: partialNames(s.slice(open.form.bodyFrom, at)),
              tagHelper: false, webForms: false,
            },
          });
        }
      }
      j++;
    }
    this.out.code(from, to);
  }

  /** `<script runat="server">` members: the render method is closed around them. */
  private serverScript(at: number): void {
    const s = this.src;
    const openEnd = s.indexOf(">", at) + 1;
    const close = this.lower.indexOf("</script", openEnd);
    const bodyEnd = close < 0 ? this.n : close;
    const closeEnd = close < 0 ? this.n : (s.indexOf(">", close) + 1 || this.n);
    this.out.blank(at, openEnd);
    this.out.put("} class __M" + this.members + " {");
    this.out.code(openEnd, bodyEnd);
    this.out.put("} void __R" + this.members++ + "() {");
    this.out.blank(bodyEnd, closeEnd);
    this.i = closeEnd;
  }
}

/** Pre-processes a Web Forms page / control / master into line-identical C# plus its spans. */
export function aspxToVirtual(source: string): VirtualView {
  return new AspxScanner(source).run();
}

/** A view executor: no code model of its own; the C# executor serves its virtual code. */
export const aspxSupport: LanguageSupport = {
  ...CONFIG_BASE,
  ids: ["aspx"],
  view: { host: "csharp", toVirtual: aspxToVirtual, embeds: ["javascript"], link: linkViews, partialTargets, renderTargets: renderTargetsFor([".aspx", ".ascx"]) },
};
