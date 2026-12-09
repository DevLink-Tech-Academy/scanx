import type { LanguageId } from "@scanx-sec/parser";
/**
 * The view pre-processor contract (ASP.NET Razor / Web Forms views). A view
 * executor turns a view into host-language code with the SAME line count —
 * markup blanked to spaces, every code character on its view line — plus the
 * output spans view rules look at.
 */

/** How a view writes a value into the page. */
export type ViewOutputKind = "encoded" | "raw" | "bind";

/** Where in the page an output lands. */
export type MarkupContext = "html" | "attribute" | "url-attribute" | "event-attribute" | "script" | "style";

export interface ViewSpan {
  kind: ViewOutputKind | "block" | "directive" | "form";
  /** Expression / statement / directive text exactly as written in the view. */
  text: string;
  /** 1-based view line. */
  line: number;
  /** 0-based view column. */
  column: number;
  context: MarkupContext;
  /** Lower-case attribute name for attribute contexts. */
  attribute?: string;
  /**
   * directive: `{ name, attrs }` (lower-cased); form: `{ method, hasToken, tagHelper, webForms }`;
   * attribute outputs: `{ attrStart }` (the output starts the attribute value).
   */
  data?: Record<string, unknown>;
}

/** Code of another language embedded in a view (inline scripts), line-for-line with the view. */
export interface EmbeddedCode {
  lang: LanguageId;
  code: string;
}

export interface VirtualView {
  /** Host-language compilation unit, line-for-line with the view. */
  code: string;
  spans: ViewSpan[];
  /** Why the view's code could not be balanced; non-empty = do not run code rules on `code`. */
  problems: string[];
  /** Embedded code the engine analyses with that language's rules (findings at the view line). */
  embedded?: EmbeddedCode[];
  /** Executor-owned facts about the view (layout, token, …), read only by the executor's own `link`. */
  info?: object;
}
