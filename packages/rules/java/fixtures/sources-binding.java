// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only the binding sources)
import java.security.Principal;
import java.sql.Statement;

@RestController
class ReportsBinding {
  private Statement stmt;

  // Spring binds handler parameters from the request, annotated or not (Plan 12 route params).
  @PostMapping("/reports")
  public void create(@RequestBody ReportDto dto, Principal principal) throws Exception {
    stmt.executeQuery("SELECT * FROM " + dto.getTableName()); // expect-finding: java.sql-injection
    stmt.executeQuery("SELECT * FROM audit WHERE u = '" + principal.getName() + "'");
  }

  @GetMapping("/reports")
  public void byName(String name) throws Exception {
    stmt.executeQuery("SELECT * FROM reports WHERE name = '" + name + "'"); // expect-finding: java.sql-injection
  }
}
