import { Parser } from "expr-eval";
import * as math from "mathjs";

function calc(req: any) {
  return Parser.evaluate(req.query.expr); // expect-finding: js.el-injection covers: expr-eval
}
function calcMath(req: any) {
  return math.evaluate(req.query.expr); // expect-finding: js.el-injection covers: mathjs
}
// Hardened: constant expression, user data as a variable.
function calcSafe(req: any) {
  return Parser.evaluate("price * qty", { price: 3, qty: Number(req.query.qty) });
}

// Depth parity: jexl evaluates its first argument as an expression.
async function jexlEval(req: any) {
  return jexl.eval(req.query.expr, { user: {} }); // expect-finding: js.el-injection covers: jexl
}
function jexlEvalSync(req: any) {
  return jexl.evalSync("price * " + req.body.factor); // expect-finding: js.el-injection covers: jexl
}
// Hardened: constant expression, request data as context.
async function jexlSafe(req: any) {
  return jexl.eval("price * qty", { price: 3, qty: Number(req.query.qty) });
}
