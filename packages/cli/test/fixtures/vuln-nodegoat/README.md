# vuln-nodegoat fixture

A tiny, deliberately vulnerable app whose flow *shapes* are derived from
[OWASP NodeGoat](https://github.com/OWASP/NodeGoat) (Apache-2.0). This
fixture contains no NodeGoat source code — only the minimal vulnerable
idioms needed to reproduce NodeGoat's known flow classes, rewritten from
scratch. It is used by `packages/cli/test/vuln-nodegoat.e2e.test.ts` to
prove `scanx scan --analyzers sast` catches interprocedural (cross-file)
taint flows end to end, in addition to the intraprocedural flows already
covered by the `vuln-express` fixture.

## Seeded findings

Each vulnerable line carries a `// seeded: <rule-id>` comment.

- `routes/contributions.js` — `handleContributionsUpdate`: three
  `eval(req.body.*)` calls (NodeGoat's A1 contributions handler shape).
  `js.eval-injection` is a pattern rule and fires on each `eval()` call
  independent of taint.
- `routes/research.js` — `displayResearch`: `req.query.url` is
  string-concatenated with `req.query.symbol` and the result flows into
  `needle.get(url, ...)`. `js.ssrf`.
- `routes/index.js` — `goToLink`: `req.query.url` flows directly into
  `res.redirect(...)`. `js.open-redirect`.
- `routes/allocations.js` + `data/allocations-dao.js` — the cross-file
  flow this fixture exists to prove: `displayAllocations` constructs an
  `AllocationsDAO` and calls `dao.getByUserIdAndThreshold(req.query.userId,
  ...)`; the DAO (constructor + `this.method = function (...) {...}` +
  `module.exports = { AllocationsDAO }`, matching NodeGoat's real DAO
  shape) builds a MongoDB `$where` clause from the tainted parameter.
  `js.nosql-where-injection` fires in `data/allocations-dao.js` (the sink
  file) with a trace spliced across both files.

## Clean counterpart

`safe/safe.js` mirrors each vulnerable shape but hardened, and must
produce zero findings:

- `parseInt(req.body.preTax, 10)` instead of `eval(...)`.
- `res.redirect("/dashboard")` — a literal, not a tainted value.
- `db.scores.find({ userId: id }, cb)` — a plain equality query, no
  `$where` clause.
