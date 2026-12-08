// scanx-fixture-ignore: *.entity-exposure, *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration (adjudicates only its own route rule)
declare const app: any, Order: any, requireAuth: any;
app.get("/orders/:id", requireAuth, async (req: any, res: any) => { // expect-finding: js.idor-candidate covers: Mongoose
  res.json(await Order.findById(req.params.id));
});
app.get("/mine/:id", requireAuth, async (req: any, res: any) => {
  res.json(await Order.findOne({ _id: req.params.id, owner: req.user.id })); // expect-finding: js.nosql-injection
});
app.get("/invoices/:id", requireAuth, async (req: any, res: any) => { // expect-finding: js.idor-candidate covers: Sequelize
  res.json(await Invoice.findByPk(req.params.id));
});

// Plan 12 Task 8: write-by-id.
app.delete("/orders/:id", requireAuth, async (req: any, res: any) => { // expect-finding: js.idor-candidate
  await Order.findByIdAndDelete(req.params.id);
  res.sendStatus(204);
});
app.delete("/mine/:id", requireAuth, async (req: any, res: any) => {
  const o = await Order.findById(req.params.id);
  if (o.owner !== req.user.id) return res.sendStatus(403);
  await Order.findByIdAndDelete(req.params.id);
  res.sendStatus(204);
});

// Depth parity (phase 5): Prisma findUnique and TypeORM findOneBy by a route id.
declare const prisma: any, orderRepository: any;
app.get("/orders/:id/lines", requireAuth, async (req: any, res: any) => { // expect-finding: js.idor-candidate covers: Prisma
  res.json(await prisma.order.findUnique({ where: { id: req.params.id } }));
});
app.get("/carts/:id", requireAuth, async (req: any, res: any) => { // expect-finding: js.idor-candidate covers: Prisma
  res.json(await prisma.cart.findUniqueOrThrow({ where: { id: Number(req.params.id) } }));
});
app.get("/shipments/:id", requireAuth, async (req: any, res: any) => { // expect-finding: js.idor-candidate covers: TypeORM
  res.json(await orderRepository.findOneBy({ id: req.params.id }));
});
// Hardened: the lookup is scoped to the current principal.
app.get("/my-orders/:id", requireAuth, async (req: any, res: any) => {
  res.json(await prisma.order.findFirst({ where: { id: req.params.id, ownerId: req.user.id } }));
});
app.get("/my-carts/:id", requireAuth, async (req: any, res: any) => {
  const cart = await prisma.cart.findUnique({ where: { id: req.params.id } });
  if (cart.ownerId !== req.user.id) return res.sendStatus(403);
  res.json(cart);
});
app.get("/my-shipments/:id", requireAuth, async (req: any, res: any) => {
  res.json(await orderRepository.findOneBy({ id: req.params.id, owner: { id: req.user.id } }));
});
// Hardened: a findUnique keyed by the session principal, not a route id.
app.get("/me", requireAuth, async (req: any, res: any) => {
  res.json(await prisma.user.findUnique({ where: { id: req.user.id } }));
});
