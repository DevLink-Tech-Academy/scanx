function login(req: any, logger: any) {
  console.log("login attempt", req.body.username, req.body.password); // expect-finding: js.sensitive-log covers: console
  logger.info("token " + req.headers.authorization); // expect-finding: js.sensitive-log covers: winston
}
function loginPino(req: any, logger: any) {
  logger.debug({ user: req.body.username, pwd: req.body.password }, "login"); // expect-finding: js.sensitive-log covers: pino
}
// Hardened: non-sensitive field only.
function loginSafe(req: any) {
  console.log("login attempt", req.body.username);
}

// Plan 12 Task 12: a model property named like a secret reaches a log; masked is fine.
function audit(user: any, logger: any) {
  console.info("user", user.email, user.password); // expect-finding: js.sensitive-log
  logger.warn("card " + mask(user.cardNumber));
}
declare function mask(v: string): string;

// Plan 13: the password taints the mail object, not its other fields.
function welcome(user: any, logger: any) {
  const mail = { to: user.email, body: "Your password: " + user.password };
  logger.info("mail sent to " + mail.to);
  logger.info("mail", mail); // expect-finding: js.sensitive-log
}
