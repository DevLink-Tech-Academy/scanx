# vuln-csharp fixture

A tiny, deliberately vulnerable ASP.NET-shaped C# app whose flow *shapes* are
derived from common [WebGoat.NET](https://github.com/OWASP/WebGoat.NET)
idioms (`Request.QueryString[...]`/`Request.Form[...]` sources reaching
`System.Data.SqlClient.SqlCommand` and `System.Diagnostics.Process.Start`
sinks). This fixture contains no WebGoat.NET source code — only the minimal
vulnerable idioms needed to reproduce that app's known flow classes, rewritten
from scratch. It is used by `packages/cli/test/vuln-csharp.e2e.test.ts` to
prove `scanx scan --analyzers sast` catches the C# executor's interprocedural
(cross-file) and intraprocedural taint flows end to end (Plan 4, Task 10).

## `var`-style declaration boundary (Task 9 carryover)

The pinned C# grammar's `variable_declarator` (the node a `var x = f();` /
`string x = f();` declaration-with-initializer parses to) is fieldless, so
`csharp.ts`'s `assignmentSpecs` cannot hop taint through it (see that file's
comment for the three-way grammar verification). Only `assignment_expression`
(declare-then-assign: `string x; x = f();`) hops. Every variable in this
fixture that must carry taint across a hop is written in that
declare-then-assign shape — the same idiom
`packages/rules/csharp/fixtures/*.cs` (Task 9) uses — rather than the
brief's originally-sketched `var x = f();` shape, which would silently carry
no taint under this grammar and produce zero findings.

## Seeded findings

Each vulnerable line carries a `// seeded: <rule-id>` comment.

- `Controllers/UserController.cs` + `Data/UserDao.cs` + `Data/UserDaoAlt.cs`
  (plus the flow-less `Data/IUserDao.cs` declaration) — the cross-file
  **capped dispatch fan-out** this fixture exists to prove (Plan 6, Task 3):
  `UserController.Lookup` reads `Request.QueryString["id"]` (assigned to `id`
  via declare-then-assign) and calls `dao.FindById(id)`. `IUserDao` declares
  `FindById(string id)` with no body (a bodyless, flow-less
  `method_declaration` — see `IUserDao.cs`'s own comment); `UserDao` and
  `UserDaoAlt` both implement it identically, each building a SQL string by
  concatenating the tainted parameter and passing it to
  `new SqlCommand(q, conn)`. C# has **no import-based file resolution at
  all** — `csharp.ts`'s `resolveImport` unconditionally returns `null` (same
  namespace/project files need no import statement) — so narrowing never
  reduces `FindById`'s 3-member candidate set (1 declaration + 2
  implementations) to one, and the cross-file linker's tier-2 capped
  dispatch fan-out (Plan 6, Task 2) links it in full: `flowBearing`
  (`UserDao` + `UserDaoAlt`, 2) is within the default `sast.linkFanoutMax`
  cap (3), so BOTH implementations fire `cs.sql-injection`, each tagged
  `metadata.dispatch = { candidates: 3 }` (the full candidate-set width, not
  the flow-bearing count the cap is measured against) with a trace spliced
  across both files (`call FindById`). This is also the proof that a sink
  reachable ONLY through the linker — neither `UserDao.FindById` nor
  `UserDaoAlt.FindById` has an intraprocedural finding of its own, since
  `id` only becomes tainted once a caller passes it in — never collides with
  an intraprocedural twin (the pipeline dedupes intraprocedural findings
  ahead of linked ones by fingerprint, which would otherwise silently
  swallow the linked finding's `dispatch` tag). C# has no resolver in the
  loop whatsoever here — a stronger proof of the name-index path than
  php/go's fixtures, which at least have an import statement the resolver
  could theoretically (but doesn't) use.
- `Controllers/RunController.cs` — `Run`: `Request.Form["exe"]` (assigned to
  `exe` via declare-then-assign) flows directly into `Process.Start(exe)`
  within the same method. `cs.cmd-injection`, intraprocedural, unaffected by
  the fan-out above.

## Clean counterpart

`Safe/SafeQueries.cs` mirrors both shapes but hardened: `new SqlCommand(...)`
is constructed from a fixed parameterized-query literal
(`"SELECT * FROM users WHERE id = @id"`) with the tainted `id` bound only via
`cmd.Parameters.AddWithValue("@id", id)` — never captured by the sink
pattern's `$DATA` position — and `Process.Start("notepad.exe")` passes only a
literal. Neither `cs.sql-injection` nor `cs.cmd-injection` has any tainted
data reaching a captured sink position, so this file is expected-silent, not
a gap to tune away (mirrors go/php's `safe/` fixture discipline).
