// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
import java.sql.*;

class StoredSql {
  void vulnerable(Connection conn, Statement stmt) throws Exception {
    ResultSet rs = conn.createStatement().executeQuery("SELECT name FROM users");
    String name = rs.getString(1);
    stmt.executeQuery("SELECT * FROM audit WHERE name = '" + name + "'"); // expect-finding: java.sql-injection-stored  covers: JDBC
  }
  // Hardened: the stored value is bound as a parameter.
  void safe(Connection conn) throws Exception {
    ResultSet rs = conn.createStatement().executeQuery("SELECT name FROM users");
    String name = rs.getString(1);
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM audit WHERE name = ?");
    ps.setString(1, name);
  }
  // Depth: values read back through Spring JDBC, JPA and Spring Data.
  void template(JdbcTemplate jdbcTemplate) {
    String name = jdbcTemplate.queryForObject("SELECT name FROM users WHERE id = 1", String.class);
    jdbcTemplate.update("DELETE FROM audit WHERE name = '" + name + "'"); // expect-finding: java.sql-injection-stored  covers: Spring JdbcTemplate
  }
  void jpa(javax.persistence.EntityManager em) {
    User u = em.find(User.class, 1L);
    em.createQuery("FROM Audit a WHERE a.name = '" + u.getName() + "'"); // expect-finding: java.sql-injection-stored  covers: JPA / Hibernate
  }
  void repository(UserRepository repo, Statement stmt) throws Exception {
    User u = repo.findById(1L).get();
    stmt.executeQuery("SELECT * FROM audit WHERE name = '" + u.getName() + "'"); // expect-finding: java.sql-injection-stored  covers: Spring Data repositories
  }
  // Hardened: the stored value is bound.
  void templateSafe(JdbcTemplate jdbcTemplate) {
    String name = jdbcTemplate.queryForObject("SELECT name FROM users WHERE id = 1", String.class);
    jdbcTemplate.update("DELETE FROM audit WHERE name = ?", name);
  }
  // FP tuning R4: any stored-data lookup (a derived Spring Data finder, a JdbcTemplate query)
  // reads stored text — java.sql-injection treats it as clean, so it is reported here.
  void derivedFinder(ReportDefinitionRepository reports, JdbcTemplate jdbcTemplate, String code) {
    ReportDefinition def = reports.findByReportCodeAndIsActiveTrue(code).orElseThrow();
    jdbcTemplate.queryForList(def.queryTemplate()); // expect-finding: java.sql-injection-stored
    java.util.List<String> cols = jdbcTemplate.query("SELECT column_name FROM cols", (rs, n) -> rs.getString(1));
    jdbcTemplate.queryForList("SELECT " + String.join(", ", cols) + " FROM t"); // expect-finding: java.sql-injection-stored
  }
}
