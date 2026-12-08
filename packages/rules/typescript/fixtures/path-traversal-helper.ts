// Depth parity (phase 3 fix pass): a helper imported from an application
// module shares the fs name but is not the fs call.
import { readFile, unlink } from "./storage";
import { createReadStream as open } from "fs";
async function helperRead(req: any) {
  return readFile(req.query.key);
}
async function helperUnlink(req: any) {
  await unlink(req.body.provider);
}
// A require-destructured fs call is the fs one.
const { readFileSync } = require("node:fs");
function requiredRead(req: any) {
  return readFileSync(req.query.p, "utf8"); // expect-finding: js.path-traversal
}
