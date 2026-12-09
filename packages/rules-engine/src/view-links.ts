import type { LanguageId } from "@scanx-sec/parser";
import type { VirtualView } from "./languages/view-types.js";
import { getLanguageSupport } from "./languages/index.js";
import type { FileFacts } from "./summary.js";

/**
 * Project-level joins over a scan's view files. Generic: what links one view to
 * another (layouts, partials, folder-wide imports) is each view executor's own
 * `view.link`; this module only hands every executor the project's views.
 */

/** A view file pre-processed once for the whole scan. */
export interface PreparedView {
  /** Repo-relative, forward-slash path. */
  file: string;
  lang: LanguageId;
  vv: VirtualView;
}

/**
 * Render linking: for each view some host file renders, whether any
 * of those renders passes a tainted model. A view no render resolves to is absent
 * (the caller applies `sast.views.modelSourceWhenUnlinked`).
 */
export function resolveViewModels(facts: readonly FileFacts[], views: readonly PreparedView[]): Map<string, boolean> {
  const byLang = new Map<LanguageId, Map<string, true>>();
  for (const v of views) {
    let m = byLang.get(v.lang);
    if (!m) byLang.set(v.lang, (m = new Map()));
    m.set(v.file, true);
  }
  const out = new Map<string, boolean>();
  for (const f of facts)
    for (const r of f.viewRenders ?? [])
      for (const [lang, files] of byLang)
        for (const t of getLanguageSupport(lang)?.view?.renderTargets?.(r.render, f.file, files) ?? [])
          out.set(t, (out.get(t) ?? false) || r.tainted);
  // A view another view renders as a partial may get that view's model: never clean by
  // controller renders alone (it falls back to the unlinked policy instead).
  const byFile = new Map(views.map((v) => [v.file, v.vv]));
  for (const v of views)
    for (const t of getLanguageSupport(v.lang)?.view?.partialTargets?.(v.file, v.vv, byFile) ?? [])
      if (out.get(t) === false) out.delete(t);
  return out;
}

/** Lets every view's executor adjust its spans from the other views of the project. */
export function linkViewSpans(views: readonly PreparedView[]): void {
  const byFile = new Map(views.map((v) => [v.file, v.vv]));
  for (const v of views) getLanguageSupport(v.lang)?.view?.link?.(v.file, v.vv, byFile);
}
