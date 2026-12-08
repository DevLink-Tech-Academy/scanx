// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
import java.sql.Connection
import java.sql.Statement

class StoredSql {
    fun vulnerable(conn: Connection, stmt: Statement) {
        val rs = conn.createStatement().executeQuery("SELECT name FROM users")
        val name = rs.getString(1)
        stmt.executeQuery("SELECT * FROM audit WHERE name = '" + name + "'") // expect-finding: kt.sql-injection-stored covers: JDBC
    }

    // Hardened: bound as a parameter.
    fun safe(conn: Connection) {
        val rs = conn.createStatement().executeQuery("SELECT name FROM users")
        val name = rs.getString(1)
        val ps = conn.prepareStatement("SELECT * FROM audit WHERE name = ?")
        ps.setString(1, name)
    }
}

// Depth phase 1: a value JdbcTemplate read back is concatenated into JdbcTemplate SQL.
class StoredJdbcTemplate {
    fun vulnerable(jdbcTemplate: JdbcTemplate, mapper: RowMapper<String>) {
        val name = jdbcTemplate.queryForObject("SELECT name FROM users WHERE id = 1", String::class.java)
        jdbcTemplate.update("DELETE FROM audit WHERE name = '" + name + "'") // expect-finding: kt.sql-injection-stored covers: Spring JdbcTemplate
        jdbcTemplate.query("SELECT * FROM audit WHERE name = '$name'", mapper) // expect-finding: kt.sql-injection-stored covers: Spring JdbcTemplate
    }

    // Hardened: the stored value is bound as a parameter.
    fun safe(jdbcTemplate: JdbcTemplate, mapper: RowMapper<String>) {
        val name = jdbcTemplate.queryForObject("SELECT name FROM users WHERE id = 1", String::class.java)
        jdbcTemplate.update("DELETE FROM audit WHERE name = ?", name)
        jdbcTemplate.query("SELECT * FROM audit WHERE name = ?", mapper, name)
    }
}
