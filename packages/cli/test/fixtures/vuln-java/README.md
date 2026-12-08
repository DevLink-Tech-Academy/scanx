# vuln-java fixture

A tiny, deliberately vulnerable Java app whose flow *shapes* are derived from
common [OWASP WebGoat](https://github.com/WebGoat/WebGoat) lesson idioms
(request-parameter sources reaching SQL/command sinks). This fixture contains
no WebGoat source code — only the minimal vulnerable idioms needed to
reproduce WebGoat's known flow classes, rewritten from scratch. It is used by
`packages/cli/test/vuln-java.e2e.test.ts` to prove `scanx scan --analyzers
sast` catches the Java executor's interprocedural (cross-file) and
intraprocedural taint flows end to end (Plan 4, Task 4).

## Seeded findings

Each vulnerable line carries a `// seeded: <rule-id>` comment.

- `web/UserController.java` + `dao/UserDao.java` — the cross-file flow this
  fixture exists to prove: `UserController.lookup` reads
  `request.getParameter("id")` and calls `dao.findById(id)`; `UserDao`, in a
  different directory/package, builds a SQL string by concatenating the
  tainted parameter and passes it to `stmt.executeQuery(q)`. `java.sql-injection`
  fires in `dao/UserDao.java` (the sink file) with a trace spliced across both
  files (`call findById`). The call crosses via a regular instance method
  call, not a constructor — `new X(...)` call args are a documented Task-3
  boundary (`calleeName()` returns null for `object_creation_expression`), so
  this fixture deliberately avoids routing taint through a `new` call.
- `web/Exec.java` — `Exec.run`: `request.getParameter("c")` flows directly
  into `Runtime.getRuntime().exec(c)` within the same method.
  `java.cmd-injection`, intraprocedural.

## Clean counterpart

`safe/Safe.java` mirrors the SQL shape but hardened: a `PreparedStatement`
bound via `ps.setString(1, "constant")` (a literal, not tainted) and called
with `ps.executeQuery()` — zero arguments. This zero-arg call must NOT match
the `$STMT.executeQuery($DATA)` sink pattern (which requires exactly one
argument); it exists specifically to pin that arity behavior.
