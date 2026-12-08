// routes/contributions.js — 3x eval, NodeGoat A1 shape
function handleContributionsUpdate(req, res) {
  const preTax = eval(req.body.preTax);      // seeded: js.eval-injection
  const afterTax = eval(req.body.afterTax);  // seeded: js.eval-injection
  const roth = eval(req.body.roth);          // seeded: js.eval-injection
  return { preTax, afterTax, roth };
}
module.exports = { handleContributionsUpdate };
