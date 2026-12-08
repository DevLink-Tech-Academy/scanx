import * as vm from "vm";
function runNew(req: any) {
  return vm.runInNewContext(req.body.code, {}); // expect-finding: js.code-injection covers: node:vm
}
function runThis(req: any) {
  return vm.runInThisContext(req.query.expr); // expect-finding: js.code-injection
}
function script(req: any) {
  return new vm.Script(req.body.code); // expect-finding: js.code-injection
}
function vm2(req: any, sandbox: any) {
  return new VM({ sandbox }).run(req.body.code); // expect-finding: js.code-injection covers: vm2
}
// Hardened: constant code.
function fixed() {
  return vm.runInNewContext("1 + 1", {});
}

// Depth parity: isolated-vm contexts and isolates run the string as code.
async function ivmEval(req: any, context: any) {
  return context.eval(req.body.code); // expect-finding: js.code-injection covers: isolated-vm
}
async function ivmScript(req: any, isolate: any) {
  const script = await isolate.compileScript("result = " + req.query.expr); // expect-finding: js.code-injection covers: isolated-vm
  return script;
}
// Hardened: constant code; request data handed over as a copied value.
async function ivmSafe(req: any, context: any, isolate: any) {
  await context.global.set("input", req.body.value);
  await isolate.compileScript("result = input * 2");
  return context.eval("result");
}
