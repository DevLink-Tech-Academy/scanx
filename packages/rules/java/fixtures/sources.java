// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (route rules see its controllers too; not adjudicated here)
import java.sql.Statement;

// Shared source set (Plan 7 Task 2): each source feeds the same sql sink.
class Sources {
  void fromParameterValues(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    stmt.executeQuery("SELECT * FROM t WHERE id=" + request.getParameterValues("id")[0]); // expect-finding: java.sql-injection
  }
  void fromQueryString(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    stmt.executeQuery("SELECT * FROM t WHERE q=" + request.getQueryString()); // expect-finding: java.sql-injection
  }
  void fromCookies(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    String v = request.getCookies()[0].getValue();
    stmt.executeQuery("SELECT * FROM t WHERE c=" + v); // expect-finding: java.sql-injection
  }
  void fromReader(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    String line = request.getReader().readLine();
    stmt.executeQuery("SELECT * FROM t WHERE b=" + line); // expect-finding: java.sql-injection
  }
  @PostMapping("/b")
  String fromRequestBody(@RequestBody String body, Statement stmt) throws Exception {
    stmt.executeQuery("SELECT * FROM t WHERE b=" + body); // expect-finding: java.sql-injection
    return "ok";
  }
  @GetMapping("/c")
  String fromCookieValue(@CookieValue("sid") String sid, Statement stmt) throws Exception {
    stmt.executeQuery("SELECT * FROM t WHERE s=" + sid); // expect-finding: java.sql-injection
    return "ok";
  }
  // Hardened: constant query.
  void constant(Statement stmt) throws Exception {
    stmt.executeQuery("SELECT 1");
  }
  // Plan 7 Task 9 (OWASP Benchmark shapes): header enumerations, the parameter map/names.
  void fromHeaderEnum(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    java.util.Enumeration<String> headers = request.getHeaders("X-Id");
    String v = headers.nextElement();
    stmt.executeQuery("SELECT * FROM t WHERE h=" + v); // expect-finding: java.sql-injection
  }
  void fromParamMap(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    String[] values = request.getParameterMap().get("v");
    stmt.executeQuery("SELECT * FROM t WHERE v=" + values[0]); // expect-finding: java.sql-injection
  }
  void fromParamNames(javax.servlet.http.HttpServletRequest request, Statement stmt) throws Exception {
    java.util.Enumeration<String> names = request.getParameterNames();
    String n = names.nextElement();
    stmt.executeQuery("SELECT * FROM t WHERE n=" + n); // expect-finding: java.sql-injection
  }
}
