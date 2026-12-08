import * as util from "util";
function fmt(req: any) {
  return util.format(req.query.template, 1); // expect-finding: js.format-string covers: node:util
}
// Hardened: constant format, user data as an argument.
function fmtSafe(req: any) {
  return util.format("%s", req.query.template);
}

// Depth parity: console.* formats its first argument when more arguments follow.
function consoleFmt(req: any) {
  console.log(req.query.template, 1); // expect-finding: js.format-string covers: console
}
function consoleErr(req: any, err: any) {
  console.error("failed for " + req.body.user, err); // expect-finding: js.format-string covers: console
}
// Hardened: constant format, request data as an argument.
function consoleSafe(req: any) {
  console.log("%s", req.query.template);
}
