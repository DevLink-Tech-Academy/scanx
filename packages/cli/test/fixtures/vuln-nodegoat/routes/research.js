// routes/research.js — concatenation into needle.get
const needle = require("needle");
function displayResearch(req, res) {
  if (req.query.symbol) {
    const url = req.query.url + req.query.symbol;
    return needle.get(url, (err, resp, body) => res.send(body)); // seeded: js.ssrf
  }
  return res.render("research");
}
module.exports = { displayResearch };
