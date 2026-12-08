// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate (adjudicates only its own route rule)
declare const app: any, User: any;
app.post("/login", async (req: any, res: any) => { // expect-finding: js.user-enumeration covers: express
  const u = await User.findOne({ email: req.body.email }); // expect-finding: js.nosql-injection
  if (!u) return res.status(401).send("User not found");
  return res.status(401).send("Wrong password");
});
app.post("/signin", async (req: any, res: any) => {
  return res.status(401).send("Invalid email or password");
});
