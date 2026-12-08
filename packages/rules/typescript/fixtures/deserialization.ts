function nodeSerialize(req: any) {
  return serialize.unserialize(req.cookies.profile); // expect-finding: js.deserialization covers: node-serialize
}
function funcsterIt(req: any) {
  return funcster.deepDeserialize(req.body.fn); // expect-finding: js.deserialization covers: funcster
}
// Hardened: js-yaml >= 4 load() is the SAFE loader (the version is not visible
// to a syntactic rule, so load() is not a sink).
function jsYamlV4(req: any) {
  return yaml.load(req.body.doc);
}
// Hardened: a SERVER file's content is not attacker data just because a request
// value picked its name (Juice Shop vulnCodeSnippet).
function serverFile(req: any) {
  return yaml.load(fs.readFileSync("./data/" + req.body.key + ".yml", "utf8")); // expect-finding: js.path-traversal
}
// Hardened: JSON is data-only.
function jsonOnly(req: any) {
  return JSON.parse(req.body.doc);
}
// Depth parity (phase 3): Cryo revives functions and prototypes.
declare const Cryo: any;
function cryoIt(req: any) {
  return Cryo.parse(req.body.state); // expect-finding: js.deserialization covers: cryo
}
// Hardened: Cryo over a constant; an ordinary parse(...) of request data.
function cryoSafe(req: any, qs: any) {
  Cryo.parse("{}");
  return qs.parse(req.body.state);
}
