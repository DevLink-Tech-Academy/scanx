function run(req: any, db: any) {
  const id = req.query.id;
  const q = { $where: `this.id == ${id}` }; // expect-finding: js.nosql-where-injection covers: $where operator
  db.find(q);
}

function safe(req: any, db: any) {
  const q = { userId: req.query.id };
  db.find(q);
}

// Depth parity: Mongoose Query.$where(js) with a built predicate.
function queryWhere(req: any) {
  return User.find().$where("this.age > " + req.query.age); // expect-finding: js.nosql-where-injection covers: Mongoose aggregate / $where()
}
// Hardened: constant predicate.
function queryWhereSafe() {
  return User.find().$where("this.a > this.b");
}
