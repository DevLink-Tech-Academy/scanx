function login(user: any, req: any) {
  if (user.password === req.body.password) { // expect-finding: js.plaintext-password-compare covers: equality comparison
    return true;
  }
  return req.body.pwd == user.pwd; // expect-finding: js.plaintext-password-compare
}
// Hardened: a hash comparison; string concatenation is not a compare.
async function loginSafe(user: any, req: any, bcrypt: any) {
  const ok = await bcrypt.compare(req.body.password, user.passwordHash);
  const msg = "hi " + user.password;
  const confirmed = req.body.password == req.body.cpassword; // a confirm-password check (both request data)
  const blank = req.body.password === "";
  return ok && user.password === hash(req.body.password);
}
function hash(s: string) { return s; }
// Review: a null / undefined guard is not a password compare.
function guard(user: any) {
  return user.password == null || user.password === undefined;
}
