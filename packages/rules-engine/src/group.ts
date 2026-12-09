import { computeGroupKey, type FindingGroupRef } from "@scanx-sec/core";
import type { Rule } from "./schema.js";

/** The finding's root-cause group for a rule that declares one; spread into the finding. */
export function groupRef(rule: Rule, file: string): { group?: FindingGroupRef } {
  if (!rule.group) return {};
  const { by, title } = rule.group;
  return { group: { key: computeGroupKey(rule.id, by === "file" ? file : ""), title, by } };
}
