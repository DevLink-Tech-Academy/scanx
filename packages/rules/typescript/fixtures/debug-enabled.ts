import errorhandler from "errorhandler";
function setup(app: any) {
  app.set("env", "development"); // expect-finding: js.debug-enabled covers: express
  app.use(errorhandler()); // expect-finding: js.debug-enabled covers: errorhandler
}
// Hardened: production mode.
function setupSafe(app: any) {
  app.set("env", "production");
}
