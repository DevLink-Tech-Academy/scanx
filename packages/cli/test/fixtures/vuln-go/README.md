# vuln-go fixture

A tiny, deliberately vulnerable Go app whose flow *shapes* are derived from
common [govwa](https://github.com/0c34/govwa) idioms (`net/http` request
sources — `r.URL.Query().Get(...)`, `r.FormValue(...)` — reaching
`database/sql` query and `os/exec` command sinks). This fixture contains no
govwa source code — only the minimal vulnerable idioms needed to reproduce
govwa's known flow classes, rewritten from scratch. It is used by
`packages/cli/test/vuln-go.e2e.test.ts` to prove `scanx scan --analyzers sast`
catches the Go executor's interprocedural (cross-file) and intraprocedural
taint flows end to end (Plan 4, Task 6).

## Seeded findings

Each vulnerable line carries a `// seeded: <rule-id>` comment.

- `web/handler.go` + `store/store.go` — the cross-file flow this fixture
  exists to prove: `Lookup` reads `r.URL.Query().Get("id")` and calls
  `s.FindById(id)`; `Store.FindById`, in a different package/directory,
  builds a SQL string by concatenating the tainted parameter and passes it to
  `s.db.Query(q)`. `go.sql-injection` fires in `store/store.go` (the sink
  file) with a trace spliced across both files (`call FindById`). Go has no
  import-based file resolution for same-module packages here (the go
  executor's `resolveImport` always returns `null` — see
  `packages/rules-engine/src/languages/go.ts`), so this cross-file link rides
  the taint linker's unique-name index instead, exactly like Java's Task 4
  fixture proved for `findById`. The call crosses via a regular method call
  on a struct pointer, not a constructor — deliberately avoided per Task 5's
  note that constructor-style flows are an open boundary for this pack.
- `web/run.go` — `Run`: `r.FormValue("line")` flows directly into
  `exec.Command("sh", "-c", line)` within the same function.
  `go.shell-injection`, intraprocedural. (Not `go.cmd-injection`: that rule's
  sink pattern captures the FIRST argument as `$DATA`, and here the first
  argument is the literal `"sh"`, not `line` — untainted, so it does not
  fire. Only `go.shell-injection`'s three-argument pattern, whose `$DATA` is
  the third argument, matches.)

## Clean counterpart

`safe/safe.go` mirrors both shapes but hardened: `db.Query("SELECT * FROM
users WHERE id = $1", id)` passes a parameterized query whose sink-pattern
capture (`$DATA` in `$DB.Query($DATA, ...)`) binds to the literal query
string, not to `id` — the placeholder discipline pushes the tainted value out
of the captured position, so it must NOT fire `go.sql-injection` (mirrors the
JS pack's `safeLookup` discipline: this is expected-silent behavior, not a
gap to tune away). `exec.Command("ls", "-l")` passes only literals, so
`go.shell-injection`/`go.cmd-injection` have no tainted data to match either.
