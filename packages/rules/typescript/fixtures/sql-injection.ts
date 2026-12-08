function run(req: any, db: any) {
  const q = req.query.q;
  db.query(q); // expect-finding: js.sql-injection covers: mysql
}

function safe(req: any, db: any) {
  db.query("SELECT 1");
}

// Plan 7 Task 3: knex/sequelize raw + Prisma unsafe raw APIs.
function knexRaw(req: any, knex: any) {
  knex.raw("SELECT * FROM users WHERE id = " + req.query.id, []); // expect-finding: js.sql-injection covers: knex
}
function prismaQueryRawUnsafe(req: any, prisma: any) {
  prisma.$queryRawUnsafe("SELECT * FROM users WHERE id = " + req.query.id); // expect-finding: js.sql-injection covers: Prisma
}
function prismaExecuteRawUnsafe(req: any, prisma: any) {
  prisma.$executeRawUnsafe("DELETE FROM users WHERE id = " + req.query.id); // expect-finding: js.sql-injection
}
// Depth parity: pg, Sequelize and TypeORM raw query APIs share the query($sql) shape.
function pgQuery(req: any, pool: any) {
  pool.query("SELECT * FROM users WHERE id = " + req.query.id); // expect-finding: js.sql-injection covers: pg
}
function sequelizeQuery(req: any, sequelize: any) {
  sequelize.query("SELECT * FROM users WHERE id = " + req.query.id); // expect-finding: js.sql-injection covers: Sequelize
}
function typeormQuery(req: any, dataSource: any) {
  dataSource.query("SELECT * FROM users WHERE id = " + req.query.id); // expect-finding: js.sql-injection covers: TypeORM
}
function pgQuerySafe(req: any, pool: any) {
  pool.query("SELECT * FROM users WHERE id = $1", [req.query.id]);
}
// Hardened: bound parameter to the safe raw API.
function knexRawSafe(req: any, knex: any) {
  knex.raw("SELECT * FROM users WHERE id = ?", [req.query.id]);
}
