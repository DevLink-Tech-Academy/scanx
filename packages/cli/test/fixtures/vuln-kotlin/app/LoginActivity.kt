package app

import android.content.Intent
import android.database.sqlite.SQLiteDatabase

// KOTLIN CROSS-FILE PROOF (Plan 5, Task 3): the brief originally sketched
// LoginActivity.onCreate calling helper.findUser(user) so taint would cross
// into QueryHelper.kt. Plan 4, Task 12 dropped that call as a controller
// ruling: Task 11's grammar investigation found tree-sitter-kotlin's
// call-argument list sits two levels below call_expression
// (call_expression[callee, call_suffix[value_arguments[...]]]), so no single
// ChildSelector could reach it and kotlin v1 was intraprocedural-only.
// Plan 5, Task 2 landed SelectorPath (kotlin.ts's callSpecs/argsField/
// unitNameSelector), which reaches that nested shape, so this call is
// restored: LoginActivity.onCreate now keeps its own intraprocedural
// sql-injection flow (source and sink both here) AND calls
// helper.findUser(user), carrying the same tainted `user` local across the
// file boundary into QueryHelper.kt's now-live finding. See that file's
// header comment and packages/cli/test/vuln-kotlin.e2e.test.ts.
class LoginActivity(private val db: SQLiteDatabase, private val helper: QueryHelper) {
    fun onCreate(intent: Intent) {
        val user = intent.getStringExtra("user")
        db.rawQuery("SELECT * FROM users WHERE name = '" + user + "'", null) // seeded: kt.sql-injection (intraprocedural)
        helper.findUser(user) // seeded: kt.sql-injection (interprocedural — links into QueryHelper.kt)
    }
}
