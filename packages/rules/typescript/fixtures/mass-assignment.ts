function create(req: any, res: any, User: any) {
  return User.create(req.body); // expect-finding: js.mass-assignment covers: Mongoose
}
function update(req: any, user: any) {
  Object.assign(user, req.body); // expect-finding: js.mass-assignment covers: Object.assign
  return { ...req.body, id: user.id }; // spreading into a plain object is not a model bind
}
function build(req: any, Order: any) {
  return Order.build(req.body); // expect-finding: js.mass-assignment covers: Sequelize
}
// Hardened: pick the allowed fields.
function createSafe(req: any, User: any) {
  const { name, email } = req.body;
  return User.create({ name, email });
}
// Review: hashing / URL-encoding the body is not binding it to a model.
function webhook(req: any, crypto: any, key: string) {
  const hmac = crypto.createHmac("sha256", key);
  hmac.update(req.body);
  return new URLSearchParams(req.query);
}
// Depth parity (phase 3): Prisma data: req.body.
function prismaCreate(req: any, prisma: any) {
  return prisma.user.create({ data: req.body }); // expect-finding: js.mass-assignment covers: Prisma
}
function prismaUpdate(req: any, prisma: any) {
  return prisma.user.update({ where: { id: req.params.id }, data: req.body }); // expect-finding: js.mass-assignment
}
// Hardened: explicit fields.
function prismaSafe(req: any, prisma: any) {
  return prisma.user.create({ data: { name: req.body.name, email: req.body.email } });
}
// Depth parity (phase 3): TypeORM repository.save / merge of the whole body.
function typeormSave(req: any, userRepository: any) {
  return userRepository.save(req.body); // expect-finding: js.mass-assignment covers: TypeORM
}
function typeormMerge(req: any, user: any, dataSource: any) {
  return dataSource.getRepository(User).merge(user, req.body); // expect-finding: js.mass-assignment
}
// Hardened: picked fields; ordinary save / merge receivers.
function typeormSafe(req: any, userRepository: any, draftStore: any, config: any) {
  userRepository.save({ name: req.body.name });
  draftStore.save(req.body);
  return config.merge(defaults, req.body);
}
