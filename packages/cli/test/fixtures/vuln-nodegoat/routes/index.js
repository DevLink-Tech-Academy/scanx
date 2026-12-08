// routes/index.js — open redirect
function goToLink(req, res) {
  return res.redirect(req.query.url);        // seeded: js.open-redirect
}
module.exports = { goToLink };
