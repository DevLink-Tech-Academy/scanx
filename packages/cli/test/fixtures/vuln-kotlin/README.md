# vuln-kotlin fixture

A tiny, deliberately vulnerable Android-shaped Kotlin app whose flow *shapes*
are derived from common [InsecureShop](https://github.com/hax0rgb/InsecureShop)
idioms (`Intent`-extra sources reaching `SQLiteDatabase.rawQuery` and
`WebView.loadUrl` sinks). This fixture contains no InsecureShop source code —
only the minimal vulnerable idioms needed to reproduce its known flow
classes, rewritten from scratch. It is used by
`packages/cli/test/vuln-kotlin.e2e.test.ts` to prove `scanx scan --analyzers
sast` catches the Kotlin executor's taint flows end to end, including
cross-file interprocedural linking (Plan 5, Task 3).

## Cross-file linking (Plan 5, Task 3 — supersedes Plan 4, Task 12's shrink)

`task-12-brief.md` (Plan 4) was written before Task 11 landed the kotlin
executor and found that **tree-sitter-kotlin's call-argument list sits two
levels below `call_expression`**
(`call_expression[callee, call_suffix[value_arguments[value_argument...]]]`),
so no single `ChildSelector` could address it — `kotlin.ts`'s `callSpecs`
was `[]` and `paramsField` was inert, making kotlin intraprocedural-only in
v1 and forcing this fixture's `LoginActivity.kt` to drop its call into
`QueryHelper.kt`.

**Plan 5, Task 2 landed `SelectorPath`** — a selector, or an array of
selectors applied stepwise — which reaches that nested argument list, so
`kotlin.ts`'s `callSpecs`, `paramsField`, and `unitNameSelector` (needed
because this grammar defines no field names at all, so a function's own name
has to be read positionally too) are all live now. Kotlin is no longer
intraprocedural-only: a caller's tainted argument is summarized into a
call-site taint, a callee's parameter is seeded from it, and the taint
linker's unique-name index connects the two across files.

This fixture's original brief sketch — `LoginActivity.onCreate` calling
`helper.findUser(user)` so taint crosses into `QueryHelper.kt` — is restored:

- **`app/LoginActivity.kt`** keeps its own intraprocedural sql-injection flow
  (source `intent.getStringExtra("user")` and sink `db.rawQuery(...)` both in
  `onCreate`) **and** now also calls `helper.findUser(user)`, carrying the
  same tainted `user` local across the file boundary.
- **`app/QueryHelper.kt`** is no longer a known-false-negative pin — it is
  the kotlin cross-file proof-point, mirroring the go/java/php fixtures'
  `FindById`/equivalent cross-file helper. Its parameter is named `name`
  (deliberately distinct from the caller's `user`), because kotlin's taint
  propagation keys on leaf text and a caller-local/callee-param name
  collision would make the linked finding prove nothing about genuine
  call-argument-to-parameter linking.

## Seeded findings

Each vulnerable line carries a `// seeded: <rule-id>` comment.

- `app/LoginActivity.kt` — `onCreate`: `intent.getStringExtra("user")` is
  concatenated directly into `db.rawQuery("SELECT ... '" + user + "'", null)`
  within the same method. `kt.sql-injection`, intraprocedural (no
  `metadata.interprocedural`).
- `app/QueryHelper.kt` — `findUser`: `LoginActivity.onCreate`'s
  `helper.findUser(user)` call seeds this method's `name` parameter, which
  flows into `db.rawQuery(q, null)`. `kt.sql-injection`, **interprocedural**
  (`metadata.interprocedural === true`); the finding's trace spans both
  `app/LoginActivity.kt` and `app/QueryHelper.kt` with a `call findUser` step.
- `app/WebViewActivity.kt` — `onCreate`: `intent.getStringExtra("url")` flows
  directly into `webView.loadUrl(url)` within the same method.
  `kt.webview-code-loading`, intraprocedural.

No double-count: `LoginActivity.kt`'s and `QueryHelper.kt`'s `kt.sql-injection`
findings trace back to the same source (`intent.getStringExtra("user")`) but
have distinct sink files (`db.rawQuery` in each file is its own sink), so both
are genuine, separate findings.

## Clean counterpart

`app/SafeActivity.kt` mirrors both shapes but hardened: `db.rawQuery("SELECT
* FROM users WHERE name = ?", arrayOf(name))` passes a parameterized query
whose sink-pattern capture (`$DATA` in `$DB.rawQuery($DATA, ...)`) binds to
the literal query string, not to `name`, and `webView.loadUrl("https://
example.com/help")` passes only a literal URL. Neither `kt.sql-injection` nor
`kt.webview-code-loading` has any tainted data reaching a captured sink
position, so this file is expected-silent, not a gap to tune away (mirrors
go/php/csharp's `safe/`/`Safe/` fixture discipline).
