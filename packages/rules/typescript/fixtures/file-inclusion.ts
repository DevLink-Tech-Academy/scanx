function loadPlugin(req: any) {
  return require("./plugins/" + req.query.name); // expect-finding: js.file-inclusion covers: require
}
async function loadModule(req: any) {
  return import(req.query.mod); // expect-finding: js.file-inclusion covers: import()
}
// Hardened: literal module specifier.
function loadFixed() {
  return require("./plugins/default");
}
