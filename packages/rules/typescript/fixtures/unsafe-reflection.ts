function dispatch(req: any) {
  return global[req.query.fn](); // expect-finding: js.unsafe-reflection covers: global
}
function dispatchWindow() {
  return window[location.hash.slice(1)](); // expect-finding: js.unsafe-reflection covers: window
}
function dispatchGlobalThis(req: any) {
  return globalThis[req.body.fn](); // expect-finding: js.unsafe-reflection covers: globalThis
}
// Hardened: allowlisted dispatch table.
const HANDLERS: Record<string, () => void> = { a: () => {}, b: () => {} };
function dispatchSafe(req: any) {
  return HANDLERS.a();
}
