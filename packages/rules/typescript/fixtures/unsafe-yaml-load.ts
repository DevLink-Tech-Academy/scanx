import * as yaml from "js-yaml";
function load(doc: string) {
  return yaml.load(doc, { schema: yaml.DEFAULT_FULL_SCHEMA }); // expect-finding: js.unsafe-yaml-load covers: js-yaml
}
// Hardened: js-yaml 4 default / safe schema.
function loadSafe(doc: string) {
  return yaml.load(doc);
}
