import android.content.Intent
import android.database.sqlite.SQLiteDatabase

class SqlInjection {
    // Vulnerable: an Intent extra is interpolated into the query text with a
    // kotlin string template and handed to rawQuery.
    fun vulnerable(intent: Intent, db: SQLiteDatabase) {
        val id = intent.getStringExtra("id")
        val query = "SELECT * FROM users WHERE id = $id"
        db.rawQuery(query, null) // expect-finding: kt.sql-injection covers: Android SQLiteDatabase
    }

    // Vulnerable: the same value reaches execSQL through concatenation.
    fun vulnerableExec(intent: Intent, db: SQLiteDatabase) {
        val id = intent.getStringExtra("id")
        db.execSQL("DELETE FROM users WHERE id = " + id) // expect-finding: kt.sql-injection covers: Android SQLiteDatabase
    }

    // Vulnerable through the OTHER arity of each sink: the 3-argument rawQuery
    // overload (with a CancellationSignal) and the 2-argument execSQL overload
    // (with bind arguments). Each arity needs its own sink clause — see the
    // note in base.yaml.
    fun vulnerableOtherArities(intent: Intent, db: SQLiteDatabase, signal: CancellationSignal) {
        val id = intent.getStringExtra("id")
        val query = "SELECT * FROM users WHERE id = $id"
        db.rawQuery(query, null, signal) // expect-finding: kt.sql-injection covers: Android SQLiteDatabase
        db.execSQL(query, arrayOf(id)) // expect-finding: kt.sql-injection covers: Android SQLiteDatabase
    }

    // Hardened: the query text is a fixed literal and the user-controlled value
    // travels as a bound selection argument.
    fun hardened(intent: Intent, db: SQLiteDatabase) {
        val id = intent.getStringExtra("id")
        db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(id))
    }

    // Vulnerable: the deep-link Uri's STRING form, `intent.dataString` (Task
    // 7 source shape), concatenated straight into execSQL.
    fun vulnerableFromDataString(intent: Intent, db: SQLiteDatabase) {
        val id = intent.dataString
        db.execSQL("DELETE FROM users WHERE id = " + id) // expect-finding: kt.sql-injection
    }

    // Vulnerable: an Intent extras Bundle's getString (Task 7 source shape)
    // interpolated into the query text and handed to rawQuery.
    fun vulnerableFromExtras(intent: Intent, db: SQLiteDatabase) {
        val id = intent.extras?.getString("id")
        val query = "SELECT * FROM users WHERE id = $id"
        db.rawQuery(query, null) // expect-finding: kt.sql-injection
    }

    // Hardened: same two new source shapes, but the value travels as a bound
    // selection argument instead of into the query text — must not fire.
    fun hardenedNewSources(intent: Intent, db: SQLiteDatabase) {
        val fromDataString = intent.dataString
        val fromExtras = intent.extras?.getString("id")
        db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(fromDataString))
        db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(fromExtras))
    }
}

// Plan 7 Task 3: JDBC / JPA sinks, same shapes as the java pack.
class KtJdbc {
    fun jdbcVulnerable(intent: Intent, conn: java.sql.Connection) {
        val id = intent.getStringExtra("id")
        conn.createStatement().executeQuery("SELECT * FROM users WHERE id = " + id) // expect-finding: kt.sql-injection covers: JDBC
    }

    fun preparedVulnerable(intent: Intent, conn: java.sql.Connection) {
        val id = intent.getStringExtra("id")
        conn.prepareStatement("SELECT * FROM users WHERE id = " + id) // expect-finding: kt.sql-injection covers: JDBC
    }

    fun jpaVulnerable(intent: Intent, em: EntityManager) {
        val id = intent.getStringExtra("id")
        em.createNativeQuery("SELECT * FROM users WHERE id = " + id) // expect-finding: kt.sql-injection covers: JPA / Hibernate
    }

    // Hardened: placeholder.
    fun preparedSafe(conn: java.sql.Connection) {
        conn.prepareStatement("SELECT * FROM users WHERE id = ?")
    }
}

// Depth phase 1: Spring JdbcTemplate query / update methods.
class KtJdbcTemplate {
    fun vulnerable(request: javax.servlet.http.HttpServletRequest, jdbcTemplate: JdbcTemplate, mapper: RowMapper<String>, restTemplate: RestTemplate) {
        val id = request.getParameter("id")
        jdbcTemplate.query("SELECT name FROM users WHERE id = " + id, mapper) // expect-finding: kt.sql-injection covers: Spring JdbcTemplate
        jdbcTemplate.queryForObject("SELECT name FROM users WHERE id = $id", String::class.java) // expect-finding: kt.sql-injection covers: Spring JdbcTemplate
        jdbcTemplate.queryForList("SELECT * FROM users WHERE id = " + id) // expect-finding: kt.sql-injection covers: Spring JdbcTemplate
        jdbcTemplate.update("DELETE FROM users WHERE id = " + id) // expect-finding: kt.sql-injection covers: Spring JdbcTemplate
        // FP tuning parity: only a JdbcTemplate-named receiver runs SQL; a condition's value is a boolean.
        restTemplate.update("DELETE FROM users WHERE id = " + id)
        jdbcTemplate.queryForList("SELECT * FROM users WHERE active = " + (id == "1") + " AND known = " + (id is String))
    }

    // Hardened: placeholders, the request value bound as an argument.
    fun hardened(request: javax.servlet.http.HttpServletRequest, jdbcTemplate: JdbcTemplate, mapper: RowMapper<String>) {
        val id = request.getParameter("id")
        jdbcTemplate.query("SELECT name FROM users WHERE id = ?", mapper, id)
        jdbcTemplate.queryForObject("SELECT name FROM users WHERE id = ?", String::class.java, id)
        jdbcTemplate.queryForList("SELECT * FROM users WHERE id = ?", id)
        jdbcTemplate.update("DELETE FROM users WHERE id = ?", id)
    }
}

// Depth phase 1: Room @RawQuery DAO fed a SimpleSQLiteQuery.
class KtRoomRawQuery {
    fun vulnerable(intent: Intent, dao: UserDao) {
        val id = intent.getStringExtra("id")
        dao.raw(SimpleSQLiteQuery("SELECT * FROM users WHERE id = " + id)) // expect-finding: kt.sql-injection covers: Room
    }

    // Hardened: a placeholder with bind arguments.
    fun hardened(intent: Intent, dao: UserDao) {
        val id = intent.getStringExtra("id")
        dao.raw(SimpleSQLiteQuery("SELECT * FROM users WHERE id = ?", arrayOf(id)))
    }
}

// Depth phase 1: JetBrains Exposed raw exec.
class KtExposedExec {
    fun vulnerable(request: javax.servlet.http.HttpServletRequest) {
        val id = request.getParameter("id")
        TransactionManager.current().exec("DELETE FROM users WHERE id = $id") // expect-finding: kt.sql-injection covers: Exposed
    }

    fun vulnerableBlock(request: javax.servlet.http.HttpServletRequest) {
        val id = request.getParameter("id")
        // A bare exec is matched as its enclosing transaction { } block (reported at that line).
        transaction { // expect-finding: kt.sql-injection covers: Exposed
            exec("DELETE FROM users WHERE id = " + id)
        }
    }

    fun vulnerableBlockLocal(request: javax.servlet.http.HttpServletRequest) {
        transaction { // expect-finding: kt.sql-injection
            val q = "DELETE FROM users WHERE id = " + request.getParameter("id")
            exec(q)
        }
    }

    // Hardened: a constant statement; the value goes through the typed DSL.
    fun hardened(request: javax.servlet.http.HttpServletRequest) {
        val id = request.getParameter("id")
        transaction {
            exec("DELETE FROM sessions WHERE expired = TRUE")
            Users.deleteWhere { Users.id eq id }
        }
        TransactionManager.current().exec("VACUUM")
    }
}

// Hardened: a project's own function named exec, outside any Exposed transaction { }.
class KtOwnExec {
    fun exec(line: String) { println(line) }
    fun run(request: javax.servlet.http.HttpServletRequest) {
        exec(request.getParameter("line"))
    }
}
