// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
declare const app: any, loginLimiter: any, h: any;
app.post("/login", h); // expect-finding: js.rate-limit-missing covers: express
app.post("/reset-password", loginLimiter, h);
app.post("/items", h);
