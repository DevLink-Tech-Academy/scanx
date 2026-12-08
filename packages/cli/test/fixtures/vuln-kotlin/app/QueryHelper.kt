package app

import android.database.sqlite.SQLiteDatabase

// KOTLIN CROSS-FILE PROOF (Plan 5, Task 3): this was a documented KNOWN-FN
// through Plan 4, Task 12 because tree-sitter-kotlin's call-argument list
// sits two levels below call_expression
// (call_expression[callee, call_suffix[value_arguments[value_argument...]]]),
// which no single ChildSelector could address, so kotlin.ts's callSpecs was
// [] and paramsField was inert (Task 11's grammar investigation). Plan 5,
// Task 2 landed SelectorPath — a selector, or an array of selectors applied
// stepwise — which reaches that nested shape, so callSpecs, paramsField and
// unitNameSelector are all live now: LoginActivity.onCreate's
// helper.findUser(user) call (app/LoginActivity.kt) is summarized into a
// call-site taint, this method's `name` parameter is seeded from it, and the
// rawQuery call below now DOES fire, linked via the taint linker's
// unique-name index (unitNameSelector resolves this function's name from its
// first simple_identifier child — see kotlin.ts's header comment).
//
// PARAMETER DELIBERATELY RENAMED from the caller's `user` to `name`: kotlin's
// taint propagation keys on LEAF TEXT, so a caller-local and callee-param
// sharing a name would make a same-name coincidence indistinguishable from
// genuine call-argument-to-parameter linking — this rename makes the linked
// finding an honest proof that the SelectorPath-based summary, not name
// matching, is what connects the two files.
//
// packages/cli/test/vuln-kotlin.e2e.test.ts asserts the linked finding's
// trace spans both files with a "call findUser" step and
// metadata.interprocedural === true — mirroring vuln-go/java/php's
// cross-file e2e rigor.
class QueryHelper(private val db: SQLiteDatabase) {
    fun findUser(name: String?) {
        val q = "SELECT * FROM users WHERE name = '" + name + "'"
        db.rawQuery(q, null) // seeded: kt.sql-injection (interprocedural — linked from app/LoginActivity.kt)
    }
}
