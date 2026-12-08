# vuln-php fixture

A tiny, deliberately vulnerable PHP app whose flow *shapes* are derived from
common [DVWA](https://github.com/digininja/DVWA) idioms (`$_GET`/`$_REQUEST`
request sources reaching `mysqli_query`/`system` sinks). This fixture contains
no DVWA source code — only the minimal vulnerable idioms needed to reproduce
DVWA's known flow classes, rewritten from scratch. It is used by
`packages/cli/test/vuln-php.e2e.test.ts` to prove `scanx scan --analyzers
sast` catches the PHP executor's interprocedural (cross-file) and
intraprocedural taint flows end to end (Plan 4, Task 8).

## Seeded findings

Each vulnerable line carries a `// seeded: <rule-id>` comment.

- `pages/lookup.php` + `lib/db.php` — the cross-file flow this fixture exists
  to prove: `lookup()` reads `$_GET['id']` and calls `findById($id)`;
  `findById`, in a different directory, builds a SQL string by concatenating
  the tainted parameter and passes it to `mysqli_query($GLOBALS['conn'], $q)`.
  `php.sql-injection` fires in `lib/db.php` (the sink file) with a trace
  spliced across both files (`call findById`). PHP has no import-based
  file resolution for a plain function call — there is no `require`/`include`
  statement anywhere in this fixture, only a call — so this cross-file link
  rides the taint linker's unique-name index instead, exactly like Java's
  Task 4 fixture and Go's Task 6 fixture proved for the same `findById` name.
  The `php.sql-injection` sink pattern `mysqli_query($C, $DATA)` captures its
  SECOND argument as `$DATA`; `$C` (the first metavariable) matches the
  `$GLOBALS['conn']` subscript expression, whatever shape it is — the pattern
  never inspects it.
- `pages/run.php` — `run()`: `$_GET['c']` flows directly into `system($c)`
  within the same function. `php.cmd-injection`, intraprocedural.

## Clean counterpart

`safe/safe.php` exercises both sink shapes but hardened: `$conn->prepare(...)`
is called (a prepared statement handle) but never executed with tainted
data — no `$DB->query($DATA)`/`mysqli_query($C, $DATA)` call is reachable
from it at all, so `php.sql-injection` has nothing to match. `system(...)`
IS called, but its argument is `escapeshellcmd($_GET['c'])`, not the raw
tainted value — `escapeshellcmd($DATA)` is a declared sanitizer for
`php.cmd-injection`, so the taint is killed before it reaches `system()`.
This pins the sanitizer-kill behavior (mirrors Java's Task 4 `Safe.java` and
Go's Task 6 `safe.go`: expected-silent, not a gap to tune away).
