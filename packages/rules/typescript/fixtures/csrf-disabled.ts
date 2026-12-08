import lusca from "lusca";
function setup(app: any) {
  app.use(lusca({ csrf: false, xframe: "SAMEORIGIN" })); // expect-finding: js.csrf-disabled covers: lusca
}
// Sails.js config/security.js
const security = { csrf: false }; // expect-finding: js.csrf-disabled covers: Sails
// Hardened: CSRF on.
function setupSafe(app: any) {
  app.use(lusca({ csrf: true }));
}
