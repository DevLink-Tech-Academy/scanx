import type { LanguageId } from "@scanx-sec/parser";
import type { LanguageSupport } from "./types.js";
import { typescriptSupport } from "./typescript.js";
import { pythonSupport } from "./python.js";
import { javaSupport } from "./java.js";
import { goSupport } from "./go.js";
import { phpSupport } from "./php.js";
import { csharpSupport } from "./csharp.js";
import { kotlinSupport } from "./kotlin.js";
import { rubySupport } from "./ruby.js";
import { yamlSupport } from "./yaml.js";
import { jsonSupport } from "./json.js";
import { tomlSupport } from "./toml.js";
import { dockerfileSupport } from "./dockerfile.js";
import { xmlSupport } from "./xml.js";
import { propertiesSupport } from "./properties.js";
import { razorSupport } from "./razor.js";
import { aspxSupport } from "./aspx.js";

export type {
  AssignmentSpec, CallSpec, ChildSelector, SelectorPath, ImportSpec, PatternReadSpec,
  LanguageSupport, PatternWrapper, WrappedPattern, DocNode, DocEntry,
} from "./types.js";

export type { ViewOutputKind, MarkupContext, ViewSpan, VirtualView } from "./view-types.js";
export { razorToVirtual } from "./razor.js";
export { aspxToVirtual } from "./aspx.js";

const EXECUTORS: LanguageSupport[] = [
  typescriptSupport, pythonSupport, javaSupport, goSupport, phpSupport, csharpSupport,
  kotlinSupport, rubySupport, yamlSupport, jsonSupport, tomlSupport, dockerfileSupport, xmlSupport, propertiesSupport,
  razorSupport, aspxSupport,
];

const REGISTRY = new Map<LanguageId, LanguageSupport>();
for (const executor of EXECUTORS) {
  for (const id of executor.ids) REGISTRY.set(id, executor);
}

/**
 * Null for a LanguageId with no executor module (the javascript/tsx ids are
 * served by the typescript executor's own `ids`). A null executor
 * degrades gracefully: pattern rules still work on the raw tree via the root
 * unit; taint variable-hop tracking needs the executor.
 */
export function getLanguageSupport(lang: LanguageId): LanguageSupport | null {
  return REGISTRY.get(lang) ?? null;
}
