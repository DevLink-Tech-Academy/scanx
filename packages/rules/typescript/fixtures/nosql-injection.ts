function login(req: any) {
  return User.findOne({ user: req.body.user, pass: req.body.pass }); // expect-finding: js.nosql-injection covers: Mongoose
}
function raw(req: any, db: any) {
  return db.collection("users").find(req.body); // expect-finding: js.nosql-injection covers: MongoDB driver
}
// Hardened: a Sequelize finder's `where` object is SQL with bound values
// (Juice Shop / DVNA models) — not a Mongo operator filter.
function sequelize(req: any) {
  return UserModel.findOne({ where: { id: req.params.id } });
}
function sequelizeDb(req: any, db: any) {
  return db.User.findOne({ where: { login: req.body.login } });
}
function sequelizeInclude(req: any) {
  return AnswerModel.findOne({ include: [{ model: UserModel, where: { email: req.body.email } }] });
}
// Hardened: an array's find() is not a database query; constant filter.
function arrayFind(req: any, users: any[]) {
  return users.find((u) => u.id === req.query.id);
}
function constant() {
  return User.findOne({ active: true });
}

// Depth parity: a request-supplied aggregation pipeline.
function pipeline(req: any) {
  return Order.aggregate(req.body.pipeline); // expect-finding: js.nosql-injection covers: Mongoose aggregate / $where()
}
// Hardened: constant pipeline with a coerced value.
function pipelineSafe(req: any) {
  return Order.aggregate([{ $match: { userId: String(req.query.id) } }]);
}
