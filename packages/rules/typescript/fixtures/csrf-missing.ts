// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
declare const app: any, csrfProtection: any, h: any;
app.post("/transfer", h); // expect-finding: js.csrf-missing covers: express
app.post("/profile", csrfProtection, h);
app.post("/api/orders", h);
