// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
declare const app: any, requireAuth: any, h: any, andRestrictTo: any;
app.post("/transfer", (req: any, res: any) => res.send(1)); // expect-finding: js.route-missing-authz covers: express
app.post("/account/delete", requireAuth, (req: any, res: any) => res.send(1));
app.post("/login", (req: any, res: any) => res.send(1));
app.get("/items", h);
app.delete("/user/:id", andRestrictTo("admin"), (req: any, res: any) => res.send(1));
