function promote(req: any, user: any) {
  user.role = req.body.role; // expect-finding: js.role-from-request covers: property assignment
  user.isAdmin = req.query.admin; // expect-finding: js.role-from-request
}
function register(req: any, User: any) {
  return User.insert({ name: "n", role: req.body.role }); // expect-finding: js.role-from-request covers: object literal
}
// Hardened: the role comes from server-side policy.
function promoteSafe(req: any, user: any) {
  user.role = "member";
  user.nickname = req.body.nickname;
}
