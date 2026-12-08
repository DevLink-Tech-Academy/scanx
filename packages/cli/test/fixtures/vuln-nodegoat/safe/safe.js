// safe/safe.js — hardened counterparts, must stay silent
function safeHandlers(req, res, db) {
  const preTax = parseInt(req.body.preTax, 10);
  res.redirect("/dashboard");
  const dao = { byUser: (id, cb) => db.scores.find({ userId: id }, cb) };
  dao.byUser(req.query.userId, () => res.send("ok"));
  return preTax;
}
module.exports = { safeHandlers };
