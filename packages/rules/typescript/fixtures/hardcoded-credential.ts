const dbPassword = "Sup3rS3cret!"; // expect-finding: js.hardcoded-credential covers: variable declaration
const apiKey: string = "ak_live_12345678"; // expect-finding: js.hardcoded-credential
const config = { user: "app", password: "hunter2hunter2", port: 5432 }; // expect-finding: js.hardcoded-credential covers: object literal
function setup(opts: any) {
  opts.clientSecret = "cs_9f8e7d6c5b4a"; // expect-finding: js.hardcoded-credential covers: property assignment
}
// Hardened: from the environment; a field NAME is not a secret; short/empty values.
const dbPasswordEnv = process.env.DB_PASSWORD;
const passwordField = "password";
const token = "";
const fieldLabels = { password: "password" };
// A bare "token" key is a lexer token TYPE in editor grammars (Ace/CodeMirror highlight rules).
const highlight = { token: "keyword", regex: "class" };
const scope = { defaultToken: "string.regexp" }; // an editor-grammar scope name
const authToken = "tok_live_abcdefgh"; // expect-finding: js.hardcoded-credential
// Review: key NAMES, routes and header names are not secrets.
const accessToken = "access_token";
const csrfToken = "X-CSRF-TOKEN";
const env = { DB_PASSWORD: "DB_PASSWORD" };
const i18n = { password: "Passwort" };
const routes = { resetPassword: "/auth/reset-password" };
// Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
// placeholder shape, plus "not supplied / provided / set") are not credentials.
var ApiKey = 'notsupplied';
const smtpPassword = "not_provided";
const API_TOKEN = "NOT_SET";
const adminPassword = "changeme";
const stripeSecret = "your_stripe_secret";
const appSecret = "<your-app-secret>";
const jwtSecret = "xxxxxxxx";
const sessionSecret = "example-session-secret";
const vaultToken = "${VAULT_TOKEN}";
const ldapPassword = "%LDAP_PASSWORD%";
// A real value that merely starts with a placeholder word still counts.
const backupPassword = "notsupplied42!"; // expect-finding: js.hardcoded-credential
