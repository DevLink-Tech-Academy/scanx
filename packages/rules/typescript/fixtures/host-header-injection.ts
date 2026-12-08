function resetLink(req: any, transporter: any) {
  const link = "https://" + req.headers.host + "/reset?token=abc";
  transporter.sendMail({ to: "u@example.com", html: "<a href='" + link + "'>reset</a>" }); // expect-finding: js.host-header-injection covers: nodemailer
}
// Hardened: configured base URL.
function resetLinkSafe(transporter: any) {
  transporter.sendMail({ to: "u@example.com", html: "<a href='" + process.env.BASE_URL + "/reset'>reset</a>" });
}
// Depth parity (phase 2): @sendgrid/mail.
function sendgridReset(req: any) {
  const link = `https://${req.headers.host}/reset?token=abc`;
  return sgMail.send({ to: "u@example.com", from: "no-reply@example.com", html: `<a href="${link}">reset</a>` }); // expect-finding: js.host-header-injection covers: @sendgrid/mail
}
function sendgridResetSafe() {
  return sgMail.send({ to: "u@example.com", from: "no-reply@example.com", html: `<a href="${process.env.BASE_URL}/reset">reset</a>` });
}
// An ordinary `send` on a non-mail receiver.
function notMail(req: any, queue: any) {
  queue.send({ html: "https://" + req.headers.host + "/" });
}
