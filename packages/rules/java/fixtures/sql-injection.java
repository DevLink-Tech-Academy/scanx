// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (route rules see its controllers too; not adjudicated here)
import java.sql.Statement;

class SqlInjection {
  void vulnerable(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    String q = "SELECT * FROM users WHERE id=" + request.getParameter("id");
    stmt.executeQuery(q); // expect-finding: java.sql-injection  covers: JDBC
  }
  void safe(Statement stmt) throws Exception {
    stmt.executeQuery("SELECT * FROM users");
  }

  // --- Spring-annotated controller parameters (W3a) -------------------------
  // The framework binds these from the request, so the parameter IS the source:
  // no request.getParameter() call appears anywhere below.
  @RequestMapping("/users")
  String annotatedVulnerable(@RequestParam("id") String id, String unbound, Statement stmt) throws Exception {
    stmt.executeQuery("SELECT * FROM users WHERE id=" + id); // expect-finding: java.sql-injection
    // `unbound` carries no annotation, but Spring binds it from the request
    // anyway (implicit @RequestParam): a source since Plan 12's route params.
    stmt.executeQuery("SELECT * FROM users WHERE name=" + unbound); // expect-finding: java.sql-injection
    return "ok";
  }

  @RequestMapping("/orders/{id}")
  String pathVariableVulnerable(@PathVariable("id") String id, Statement stmt) throws Exception {
    String q = "SELECT * FROM orders WHERE id=" + id;
    return stmt.executeQuery(q).toString(); // expect-finding: java.sql-injection
  }

  // Hardened counterpart: same annotated source, bound as a query parameter
  // instead of concatenated, so nothing user-controlled reaches a statement.
  String annotatedHardened(@RequestParam("id") String id, java.sql.Connection conn) throws Exception {
    java.sql.PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id=?");
    ps.setString(1, id);
    ps.executeQuery();
    return "ok";
  }

  // prepareStatement($DATA) sink (Task 5): the WebGoat near-miss shape where
  // the tainted concatenation is built straight into the prepareStatement
  // call itself, regardless of how (or whether with arguments) the resulting
  // statement is later executed.
  void preparedVulnerable(@RequestParam("id") String id, java.sql.Connection conn) throws Exception {
    java.sql.PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id=" + id); // expect-finding: java.sql-injection
    ps.executeQuery();
  }

  // Plan 7 Task 3: prepareStatement overloads + JPA / JdbcTemplate sinks.
  void preparedOverload(@RequestParam("id") String id, java.sql.Connection conn) throws Exception {
    conn.prepareStatement("SELECT * FROM users WHERE id=" + id, java.sql.ResultSet.TYPE_SCROLL_INSENSITIVE, java.sql.ResultSet.CONCUR_READ_ONLY); // expect-finding: java.sql-injection
  }
  void jpaNative(@RequestParam("id") String id, javax.persistence.EntityManager em) {
    em.createNativeQuery("SELECT * FROM users WHERE id=" + id); // expect-finding: java.sql-injection  covers: JPA / Hibernate
  }
  void jpql(@RequestParam("name") String name, javax.persistence.EntityManager em) {
    em.createQuery("FROM User u WHERE u.name = '" + name + "'"); // expect-finding: java.sql-injection
  }
  void jdbcTemplateQuery(@RequestParam("id") String id, JdbcTemplate jdbc) {
    jdbc.queryForList("SELECT * FROM users WHERE id=" + id); // expect-finding: java.sql-injection  covers: Spring JdbcTemplate
  }
  void jdbcTemplateUpdate(@RequestParam("id") String id, JdbcTemplate jdbcTemplate) {
    jdbcTemplate.update("DELETE FROM users WHERE id=" + id); // expect-finding: java.sql-injection
  }
  // Hardened: a non-JDBC receiver's update(...) is not a SQL sink (WebGoat
  // CryptoUtil: Signature.update(message.getBytes()) with request-derived data).
  void signatureUpdateSafe(@RequestParam("m") String message, java.security.Signature instance) throws Exception {
    instance.update(message.getBytes("UTF-8"));
  }
  // Hardened: bound parameters.
  void jdbcTemplateSafe(@RequestParam("id") String id, JdbcTemplate jdbc) {
    jdbc.queryForList("SELECT * FROM users WHERE id=?", id);
  }

  // Depth: MyBatis SqlRunner executes a raw SQL string.
  void mybatisRunner(@RequestParam("name") String name, org.apache.ibatis.jdbc.SqlRunner sqlRunner) throws Exception {
    sqlRunner.selectAll("SELECT * FROM users WHERE name = '" + name + "'"); // expect-finding: java.sql-injection  covers: MyBatis
  }
  void mybatisRunnerDelete(@RequestParam("id") String id, java.sql.Connection conn) throws Exception {
    new SqlRunner(conn).delete("DELETE FROM users WHERE id = " + id); // expect-finding: java.sql-injection
  }
  // Hardened: MyBatis SqlRunner with a bound parameter.
  void mybatisRunnerSafe(@RequestParam("name") String name, org.apache.ibatis.jdbc.SqlRunner sqlRunner) throws Exception {
    sqlRunner.selectAll("SELECT * FROM users WHERE name = ?", name);
  }

  // Depth: jOOQ plain-SQL APIs with a request-built string.
  void jooqFetch(@RequestParam("name") String name, org.jooq.DSLContext dsl) {
    dsl.fetch("SELECT * FROM users WHERE name = '" + name + "'"); // expect-finding: java.sql-injection  covers: jOOQ
  }
  void jooqSql(@RequestParam("name") String name, org.jooq.DSLContext dsl) {
    dsl.select().from("users").where(DSL.condition("name = '" + name + "'")).fetch(); // expect-finding: java.sql-injection
    dsl.resultQuery("SELECT * FROM users WHERE name = '" + name + "'").fetch(); // expect-finding: java.sql-injection
    dsl.execute("DELETE FROM users WHERE name = '" + name + "'", 1); // expect-finding: java.sql-injection
    dsl.query(DSL.sql("DELETE FROM users WHERE name = '" + name + "'")).execute(); // expect-finding: java.sql-injection
  }
  // A project's own SQL executor object named *Executor is still a statement sink
  // (only the Commons Exec executor names are excluded).
  void sqlExecutors(@RequestParam("q") String q, QueryRunnerFacade sqlExecutor, QueryRunnerFacade queryExecutor) throws Exception {
    String built = "SELECT * FROM users WHERE name = '" + q + "'";
    sqlExecutor.executeQuery(built); // expect-finding: java.sql-injection
    queryExecutor.execute("SELECT * FROM users WHERE name = '" + q + "'"); // expect-finding: java.sql-injection
  }
  // Hardened: jOOQ plain SQL with bind values, and the typesafe DSL.
  void jooqSafe(@RequestParam("name") String name, org.jooq.DSLContext dsl) {
    dsl.fetch("SELECT * FROM users WHERE name = ?", name);
    dsl.resultQuery("SELECT * FROM users WHERE name = ?", name).fetch();
    dsl.selectFrom(USERS).where(USERS.NAME.eq(name)).fetch();
    dsl.select().from("users").where(DSL.condition("name = ?", name)).fetch();
  }

  // FP tuning R1: typed scalars (and containers of them) bound from the request
  // cannot carry SQL text; a String / DTO beside them still does.
  void typedScalars(@PathVariable java.util.UUID orgId, @RequestParam Short year, @RequestParam boolean flag,
                    @RequestParam java.util.List<Short> years, @RequestParam java.util.Optional<Long> since,
                    @RequestParam java.util.List<String> names, JdbcTemplate jdbc) {
    jdbc.queryForList("SELECT * FROM t WHERE org = '" + orgId + "' AND y = " + year + " AND f = " + flag);
    jdbc.queryForList("SELECT * FROM t WHERE y IN (" + years + ") AND s > " + since);
    jdbc.queryForList("SELECT * FROM t WHERE n IN (" + names + ")"); // expect-finding: java.sql-injection
  }
  // ...and a char array is text (review I1).
  void charArray(@RequestParam("c") char[] chars, java.sql.Statement stmt) throws Exception {
    stmt.execute("SELECT * FROM t WHERE n = '" + new String(chars) + "'"); // expect-finding: java.sql-injection
  }

  // FP tuning R2: execute / update are generic method names. A command bus, a
  // transaction template running a lambda, an executor running a method
  // reference or a *Handlers object named "template..." is not a SQL statement.
  void notSql(@RequestParam("no") String caseNo, CommandBus commands, TransactionTemplate requiresNew,
              java.util.concurrent.Executor SENDER, TemplateHandlers templateHandlers, RestTemplate restTemplate) {
    commands.execute(new ExecuteCase(caseNo, 1));
    requiresNew.execute(status -> load(caseNo));
    SENDER.execute(() -> notify(caseNo));
    templateHandlers.update(new UpdateTemplateCommand(caseNo));
    restTemplate.update(caseNo);
  }
  // FP tuning R3 / R4c: request data only DECIDES which constant fragment is appended
  // (a ternary's condition, a blank check, a size) — the SQL text stays constant.
  void conditionalFragments(@RequestParam("q") String q, @RequestParam("ids") java.util.List<String> ids, JdbcTemplate jdbc) {
    String sql = "SELECT * FROM t WHERE 1=1" + (q != null && !q.isBlank() ? " AND name = ?" : "");
    jdbc.queryForList(sql, q);
    String in = String.join(",", java.util.Collections.nCopies(ids.size(), "?"));
    jdbc.queryForList("SELECT * FROM t WHERE id IN (" + in + ")", ids.toArray());
    jdbc.queryForList("SELECT * FROM t WHERE n = " + (q.isEmpty() ? "0" : q)); // expect-finding: java.sql-injection
  }
  // FP tuning R4b: a lookup in a constant allow-list map yields a value the code chose.
  private static final java.util.Map<String, String> TABLES = java.util.Map.of("a", "hr.a");
  void allowListed(@PathVariable("t") String t, java.util.Map<String, String> tables, JdbcTemplate jdbc) {
    String table = TABLES.get(t);
    jdbc.queryForList("SELECT * FROM " + table);
    jdbc.queryForList("SELECT * FROM " + Lookups.TABLE_NAMES.get(t.toLowerCase()));
    jdbc.queryForList("SELECT * FROM " + tables.get(t)); // expect-finding: java.sql-injection
    jdbc.queryForList("SELECT * FROM " + TABLES.getOrDefault(t, t)); // expect-finding: java.sql-injection
    jdbc.queryForList("SELECT * FROM " + M.get(t)); // expect-finding: java.sql-injection
  }
  // ...while SQL text built in any form still is.
  void stillSql(@RequestParam("no") String caseNo, java.sql.Statement stmt, JdbcTemplate jdbcTemplate, byte[] raw) throws Exception {
    stmt.execute("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    jdbcTemplate.update("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    stmt.execute(new String(caseNo.getBytes())); // expect-finding: java.sql-injection
    this.getJdbcTemplate().update("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    org.example.DatabaseHelper.JDBCtemplate.queryForList("SELECT * FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
  }
  // Review I3: a JdbcTemplate reached through a factory call, a registry lookup, a cast, an
  // array element or a receiver split over lines is still one.
  void templateReceivers(@RequestParam("no") String caseNo, DsFactory factory, java.util.Map<String, JdbcTemplate> jdbcTemplates,
                         Object bean, JdbcTemplate[] jdbcs, javax.sql.DataSource ds) {
    factory.getJdbcTemplate(ds).update("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    jdbcTemplates.get("main").update("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    ((JdbcTemplate) bean).update("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    jdbcs[0].update("DELETE FROM cases WHERE no = '" + caseNo + "'"); // expect-finding: java.sql-injection
    this // expect-finding: java.sql-injection
        .jdbcTemplate
        .update("DELETE FROM cases WHERE no = '" + caseNo + "'");
  }

  // FP tuning R4a: a WHERE builder that appends only constant fragments and pushes the
  // request's values into the bind list returns constant SQL; one that splices them in does not.
  void builders(@RequestParam("q") String q, JdbcTemplate jdbc) {
    java.util.List<Object> args = new java.util.ArrayList<>();
    StringBuilder w = where(q, args);
    jdbc.queryForList("SELECT * FROM t WHERE 1=1" + w, args.toArray());
    jdbc.queryForList("SELECT * FROM t" + buildWhere(q)); // expect-finding: java.sql-injection
    jdbc.queryForList("SELECT * FROM t" + appendWhere(q)); // expect-finding: java.sql-injection
  }
  private StringBuilder where(String q, java.util.List<Object> args) {
    StringBuilder w = new StringBuilder();
    if (q != null && !q.isBlank()) { w.append(" AND name ILIKE ?"); args.add("%" + q.trim() + "%"); }
    return w;
  }
  private String buildWhere(String name) { return " WHERE name = '" + name + "'"; }
  private String appendWhere(String name) {
    StringBuilder sb = new StringBuilder(" WHERE name = '");
    sb.append(name).append("'");
    return sb.toString();
  }

  // FP tuning R5: an identifier checked against a constant allow-list (and refused
  // otherwise) is one of the code's own names; a blank check is not such a check.
  private static final java.util.Set<String> ALLOWED_TABLES = java.util.Set.of("mstr_cadre", "mstr_grade");
  void guarded(@PathVariable("table") String table, JdbcTemplate jdbc) {
    validateTable(table);
    jdbc.queryForList("SELECT * FROM hr." + table);
  }
  void inlineGuard(@PathVariable("table") String table, JdbcTemplate jdbc) {
    if (!ALLOWED_TABLES.contains(table)) {
      throw new IllegalArgumentException("Unknown table");
    }
    jdbc.queryForList("SELECT * FROM hr." + table);
  }
  void notAGuard(@PathVariable("table") String table, JdbcTemplate jdbc) {
    validateNotBlank(table);
    jdbc.queryForList("SELECT * FROM hr." + table); // expect-finding: java.sql-injection
  }
  private void validateTable(String table) {
    if (!ALLOWED_TABLES.contains(table)) {
      throw new IllegalArgumentException("Unknown table: " + table);
    }
  }
  private void validateNotBlank(String table) {
    if (table == null || table.isBlank()) throw new IllegalArgumentException("blank");
  }

  // FP tuning R4: a row FOUND with the request's value holds the database's text
  // (java.sql-injection-stored reports that reaching SQL), not the request's.
  void lookedUp(@RequestParam("code") String code, ReportDefinitionRepository reports, JdbcTemplate jdbc) {
    ReportDefinition def = reports.findByReportCode(code).orElseThrow();
    jdbc.queryForList(def.queryTemplate()); // expect-finding: java.sql-injection-stored
    jdbc.queryForList("SELECT * FROM reports WHERE code = '" + code + "'"); // expect-finding: java.sql-injection
  }

  // Phase 2 review probes: a summary never drops a value it cannot account for.
  void stillTainted(@RequestParam("n") String n, JdbcTemplate jdbc) {
    jdbc.queryForList(plusAssign(n)); // expect-finding: java.sql-injection
    jdbc.queryForList(builderArg(n)); // expect-finding: java.sql-injection
    jdbc.queryForList(arrayElem(n)); // expect-finding: java.sql-injection
    jdbc.queryForList(loopCarried(n, 3)); // expect-finding: java.sql-injection
    jdbc.queryForList(supplier(n)); // expect-finding: java.sql-injection
    jdbc.queryForList(aliased(n)); // expect-finding: java.sql-injection
    jdbc.queryForList(joined("SELECT * FROM t WHERE n='", n, "'")); // expect-finding: java.sql-injection
    jdbc.queryForList(plusAssign(/* name */ n)); // expect-finding: java.sql-injection
  }
  String plusAssign(String p) { String s = "SELECT * FROM t WHERE n='" + p + "'"; s += " ORDER BY id"; return s; }
  void addWhere(StringBuilder sb, String p) { sb.append(" WHERE n='").append(p).append("'"); }
  String builderArg(String p) { StringBuilder sb = new StringBuilder("SELECT * FROM t"); addWhere(sb, p); return sb.toString(); }
  String arrayElem(String p) { String[] parts = new String[2]; parts[0] = "SELECT * FROM t WHERE n='"; parts[1] = p; return String.join("", parts) + "'"; }
  String loopCarried(String p, int k) { String r = "SELECT 1"; String t = "SELECT 2"; for (int i = 0; i < k; i++) { r = t; t = "SELECT * FROM t WHERE n='" + p + "'"; } return r; }
  String supplier(String p) { java.util.function.Supplier<String> s = () -> "SELECT * FROM t WHERE n='" + p + "'"; return s.get(); }
  String aliased(String p) { StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE n='"); StringBuilder a = sb; sb.append(p).append("'"); return a.toString(); }
  String joined(String... ps) { return String.join("", ps); }

  // ...and only a real allow-list vets: a mutable map, an early return, a printable or open pattern do not.
  static final java.util.Map<String, String> CACHE = new java.util.concurrent.ConcurrentHashMap<>();
  void weakGuards(@RequestParam("n") String n, JdbcTemplate jdbc) {
    CACHE.put(n, "x");
    if (!CACHE.containsKey(n)) throw new IllegalArgumentException();
    jdbc.queryForList("SELECT * FROM t WHERE n='" + n + "'"); // expect-finding: java.sql-injection
  }
  void printable(@RequestParam("n") String n, JdbcTemplate jdbc) {
    if (!n.matches("[ -~]+")) throw new IllegalArgumentException();
    jdbc.queryForList("SELECT * FROM t WHERE n='" + n + "'"); // expect-finding: java.sql-injection
  }
  void openGroup(@RequestParam("n") String n, JdbcTemplate jdbc) {
    if (!n.matches("(.)*")) throw new IllegalArgumentException();
    jdbc.queryForList("SELECT * FROM t WHERE n='" + n + "'"); // expect-finding: java.sql-injection
  }
  void closedIdentifier(@RequestParam("n") String n, JdbcTemplate jdbc) {
    if (!n.matches("[A-Za-z_]{1,30}")) throw new IllegalArgumentException();
    jdbc.queryForList("SELECT * FROM t ORDER BY " + n);
  }
  void earlyReturn(@RequestParam("n") String n, JdbcTemplate jdbc) {
    validateOrSkip(n);
    jdbc.queryForList("SELECT * FROM t ORDER BY " + n); // expect-finding: java.sql-injection
  }
  private void validateOrSkip(String t) { if (t.startsWith("x")) return; if (!ALLOWED_TABLES.contains(t)) throw new IllegalArgumentException(); }
}
