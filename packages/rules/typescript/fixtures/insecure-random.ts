function generateResetToken() {
  return Math.random().toString(36).slice(2); // expect-finding: js.insecure-random covers: Math.random
}
// Hardened: crypto for secrets; Math.random for non-security use.
function generateResetTokenSafe() {
  return require("crypto").randomBytes(16).toString("hex");
}
function jitterMs() {
  return Math.random() * 100;
}
// Review: key handlers and UI code are not security contexts.
function onKeyDown() { return Math.random(); }
function handleKeyPress() { return Math.random(); }
function resetAnimation() { return Math.random(); }
function sessionChartColor() { return Math.random(); }
