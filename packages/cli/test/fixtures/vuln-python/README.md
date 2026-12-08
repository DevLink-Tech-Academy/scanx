# vuln-python fixture

A tiny, deliberately vulnerable Flask-shaped Python app whose flow *shapes*
mirror common OWASP-benchmark-style idioms (a `flask.request` source reaching
a DB-API cursor sink and an `os.system` command sink). This fixture contains
no third-party source code — only the minimal vulnerable idioms needed to
reproduce these flow classes, written from scratch. It is used by
`packages/cli/test/vuln-python.e2e.test.ts` to prove `scanx scan --analyzers
sast` catches the python executor's interprocedural (cross-file) and
intraprocedural taint flows end to end (Plan 5, Task 8).

## Seeded findings

Each vulnerable line carries a `# seeded: <rule-id>` comment.

- `app.py` + `db.py` — the cross-file flow this fixture exists to prove:
  `lookup` reads `request.args.get("q")` and calls `find(q)`; `db.find`, in a
  different file, builds a SQL string by concatenating the tainted `id`
  parameter and passes it to `cur.execute(q)`. `py.sql-injection` fires in
  `db.py` (the sink file) with a trace spliced across both files (`call
  find`). Python has no import-based file resolution here (the python
  executor's `resolveImport` always returns `null` —
  `packages/rules-engine/src/languages/python.ts`), so this cross-file link
  rides the taint linker's unique-name index instead, exactly like go's Task
  6 fixture and java's Task 4 fixture. `find` is a globally unique function
  name across this fixture's python files, so the call resolves
  unambiguously.
- `run.py` — `run`: `request.form["line"]` flows directly into
  `os.system(line)` within the same function. `py.cmd-injection`,
  intraprocedural.

## Clean counterpart

`safe.py` mirrors both shapes but hardened: `cur.execute("SELECT * FROM
users WHERE id = ?", (user_id,))` passes a parameterized query whose
sink-pattern capture (`$DATA` in `$CUR.execute($DATA, ...)`) binds to the
literal query string, not to `user_id` — the placeholder discipline pushes
the tainted value out of the captured position, so it must NOT fire
`py.sql-injection` (mirrors the go/js packs' parameterized-query discipline:
expected-silent behavior, not a gap to tune away). `os.system("ls -l")`
passes only a literal, so `py.cmd-injection` has no tainted data to match
either.
