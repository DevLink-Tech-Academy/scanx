// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
declare const app: any;
app.post("/login", (req: any, res: any) => { // expect-finding: js.session-fixation covers: express-session
  req.session.userId = req.body.user;
  res.send(1);
});
router.post("/log-in", async (ctx: any) => { // expect-finding: js.session-fixation covers: koa-session
  ctx.session.userId = ctx.request.body.user;
  ctx.body = "ok";
});
app.post("/signin", (req: any, res: any) => {
  req.session.regenerate(() => { req.session.userId = req.body.user; res.send(1); });
});
