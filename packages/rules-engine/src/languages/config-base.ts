import type { LanguageSupport } from "./types.js";

/**
 * The code-analysis half of the executor contract, empty: a config language
 * (Plan 10) has no functions, calls, assignments or imports — only documents
 * for keypath rules.
 */
export const CONFIG_BASE: Omit<LanguageSupport, "ids"> = {
  functionNodeTypes: [],
  identifierNodeTypes: [],
  assignmentSpecs: [],
  destructurePatternTypes: [],
  bindingIdentifierTypes: [],
  patternReadSpecs: [],
  literalNodeTypes: [],
  paramsField: "parameters",
  callSpecs: [],
  importSpecs: [],
  requireCalleeNames: [],
  resolveImport: () => null,
};

/** A 1-based line for a CST node. */
export const lineOf = (n: { startPosition: { row: number } }): number => n.startPosition.row + 1;
