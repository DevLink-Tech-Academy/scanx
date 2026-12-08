function alloc(req: any) {
  return Buffer.alloc(parseInt(req.query.size, 10)); // expect-finding: js.tainted-allocation covers: Buffer
}
function repeat(req: any) {
  return "x".repeat(Number(req.query.n)); // expect-finding: js.tainted-allocation covers: String.prototype.repeat
}
function slots(req: any) {
  return new Array(Number(req.query.count)); // expect-finding: js.tainted-allocation covers: Array constructor
}
// Hardened: clamped.
function allocSafe(req: any) {
  return Buffer.alloc(Math.min(parseInt(req.query.size, 10), 4096));
}
