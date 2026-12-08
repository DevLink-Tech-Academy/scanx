// scanx-fixture-ignore: *.unbounded-read (the Ktor body source reads the whole body; adjudicated in unbounded-read.kt)
import android.content.Intent
import android.database.sqlite.SQLiteDatabase

// Shared source set (Plan 7 Task 2): each source feeds the same sql sink.
class Sources {
    fun fromIntentData(intent: Intent, db: SQLiteDatabase) {
        val id = intent.data
        db.execSQL("DELETE FROM t WHERE id = " + id) // expect-finding: kt.sql-injection
    }

    fun fromKtorParameters(call: ApplicationCall, db: SQLiteDatabase) {
        val id = call.parameters["id"]
        db.execSQL("DELETE FROM t WHERE id = " + id) // expect-finding: kt.sql-injection
    }

    suspend fun fromKtorBody(call: ApplicationCall, db: SQLiteDatabase) {
        val body = call.receiveText()
        db.execSQL("DELETE FROM t WHERE b = " + body) // expect-finding: kt.sql-injection
    }

    // Hardened: constant statement.
    fun constant(db: SQLiteDatabase) {
        db.execSQL("DELETE FROM t")
    }
}
