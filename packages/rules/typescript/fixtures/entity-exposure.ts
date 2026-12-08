// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration, *.nosql-injection (adjudicates only entity-exposure)
declare const app: any, User: any;
app.get("/users", async (req: any, res: any) => {
  res.json(await User.find({})); // expect-finding: js.entity-exposure covers: Mongoose
});
app.get("/accounts", async (req: any, res: any) => {
  res.json(await Account.findAll()); // expect-finding: js.entity-exposure covers: Sequelize
});
app.get("/customers", async (req: any, res: any) => {
  res.json(await customerRepository.find()); // expect-finding: js.entity-exposure covers: TypeORM
});
// Hardened: a projection selects the public fields.
app.get("/users/summary", async (req: any, res: any) => {
  res.json(await User.find({}).select("name"));
});
// Depth parity (phase 3): Prisma model queries returned as-is.
declare const prisma: any;
app.get("/members", async (req: any, res: any) => {
  res.json(await prisma.user.findMany()); // expect-finding: js.entity-exposure covers: Prisma
});
app.get("/members/:id", async (req: any, res: any) => {
  res.json(await prisma.user.findUnique({ where: { id: req.params.id } })); // expect-finding: js.entity-exposure
});
// Hardened: a Prisma select projection.
app.get("/members/names", async (req: any, res: any) => {
  res.json(await prisma.user.findMany({ select: { name: true } }));
});
