// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
declare const User: any, db: any;

export async function vulnerable(id: number) {
  const user = await User.findByPk(id);
  await db.query("DELETE FROM audit WHERE name = '" + user.name + "'"); // expect-finding: js.sql-injection-stored covers: Sequelize
}

// Depth parity: a row read back through a raw pg / mysql query.
export async function fromRows(id: number) {
  const row = await db.query("SELECT name FROM users WHERE id = ?", [id]);
  await db.query("DELETE FROM audit WHERE name = '" + row.name + "'"); // expect-finding: js.sql-injection-stored covers: pg / mysql
}

// Hardened: bound as a parameter.
export async function safe(id: number) {
  const user = await User.findByPk(id);
  await db.query("DELETE FROM audit WHERE name = ?", [user.name]);
}

// Depth parity: Prisma model reads are stored-value sources.
declare const prisma: any;
export async function fromPrisma(id: number) {
  const user = await prisma.user.findUnique({ where: { id } });
  await prisma.$queryRawUnsafe("SELECT * FROM audit WHERE name = '" + user.name + "'"); // expect-finding: js.sql-injection-stored covers: Prisma
}
export async function fromPrismaMany() {
  const rows = await prisma.user.findMany();
  await prisma.$executeRawUnsafe(`DELETE FROM audit WHERE name = '${rows[0].name}'`); // expect-finding: js.sql-injection-stored covers: Prisma
}
// Hardened: the stored value is bound as a parameter.
export async function fromPrismaSafe(id: number) {
  const user = await prisma.user.findFirst({ where: { id } });
  await prisma.$queryRawUnsafe("SELECT * FROM audit WHERE name = $1", user.name);
}

// Depth parity: TypeORM repository reads are stored-value sources.
declare const userRepository: any, dataSource: any;
export async function fromTypeorm(id: number) {
  const user = await userRepository.findOneBy({ id });
  await dataSource.query("DELETE FROM audit WHERE name = '" + user.name + "'"); // expect-finding: js.sql-injection-stored covers: TypeORM
}
export async function fromTypeormFind() {
  const users = await userRepository.find();
  await dataSource.query(`SELECT * FROM logs WHERE owner = '${users[0].name}'`); // expect-finding: js.sql-injection-stored covers: TypeORM
}
// Hardened: bound parameter; an array's find() is not a repository read.
export async function fromTypeormSafe(id: number, columns: string[], wanted: string) {
  const user = await userRepository.findOneBy({ id });
  await dataSource.query("DELETE FROM audit WHERE name = $1", [user.name]);
  const col = columns.find((c) => c === wanted);
  await dataSource.query("SELECT " + col + " FROM users");
}
