// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
import java.sql.DriverManager
import javax.servlet.http.HttpServletRequest

class ConnectionStrings {
    fun vulnerable(request: HttpServletRequest) {
        val host = request.getParameter("host")
        DriverManager.getConnection("jdbc:postgresql://" + host + "/app", "u", "p") // expect-finding: kt.connection-string-injection covers: JDBC DriverManager
    }

    // Hardened: from the environment.
    fun safe() {
        DriverManager.getConnection(System.getenv("JDBC_URL"), "u", "p")
    }

    // Depth: HikariCP pool configuration.
    fun hikari(request: HttpServletRequest, cfg: com.zaxxer.hikari.HikariConfig) {
        val host = request.getParameter("host")
        cfg.setJdbcUrl("jdbc:postgresql://" + host + "/app") // expect-finding: kt.connection-string-injection covers: HikariCP
    }

    // Hardened: from the environment.
    fun hikariSafe(cfg: com.zaxxer.hikari.HikariConfig) {
        cfg.setJdbcUrl(System.getenv("JDBC_URL"))
    }
}
