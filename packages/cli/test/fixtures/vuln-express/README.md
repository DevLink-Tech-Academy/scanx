# vuln-express fixture

A tiny, deliberately vulnerable Express-style app used by
`packages/cli/test/vuln-app.e2e.test.ts` to prove the built-in rule pack
(`packages/rules/typescript/base.yaml`) catches real taint flows end to end
through `scanx scan --analyzers sast`, with no `.scanx/rules` directory
required.

## Seeded findings (routes.ts)

Each is marked with a `// seeded: <rule-id>` comment on the line above the
vulnerable call:

- `runReport` — `js.cmd-injection`: `req.query.cmd` flows through a template
  literal into `exec(full)`.
- `lookupUser` — `js.sql-injection`: `req.params.id` flows through string
  concatenation into `db.query(sql)`.
- `evalField` — `js.eval-injection`: `eval(req.body.expr)` — a pattern rule
  that fires on any `eval()` call regardless of taint.

## Clean counterparts (safe.ts)

`safe.ts` mirrors each shape but hardened, and must produce zero findings:

- `safeReport` — the same `exec()` call, but the argument is wrapped in
  `shellEscape(...)`, which the rule's sanitizer clause recognizes.
- `safeLookup` — a parameterized query: the SQL string is a literal, and the
  tainted value is passed as a separate bind parameter, never concatenated
  into the query text.
- `safeParse` — `JSON.parse`, not `eval`.
