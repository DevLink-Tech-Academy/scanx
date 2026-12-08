import helmet from "helmet";
function setup(app: any) {
  app.use(helmet({ contentSecurityPolicy: false, frameguard: false })); // expect-finding: js.clickjacking-disabled covers: helmet
}
// Hardened: helmet defaults (X-Frame-Options: SAMEORIGIN).
function setupSafe(app: any) {
  app.use(helmet());
}
