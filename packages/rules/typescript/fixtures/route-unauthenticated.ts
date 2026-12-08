// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
declare const app: any, isLoggedIn: any, h: any;
app.get("/admin/users", h); // expect-finding: js.route-unauthenticated covers: express
app.get("/account", isLoggedIn, h);
app.get("/items", h);
