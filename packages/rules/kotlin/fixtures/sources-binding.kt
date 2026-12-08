// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only the binding sources)
import java.security.Principal
import java.sql.Statement

@RestController
class ReportsController(private val stmt: Statement) {
    // Spring binds handler parameters from the request (Plan 12 route params).
    @PostMapping("/reports")
    fun create(@RequestBody dto: ReportDto, principal: Principal) {
        stmt.executeQuery("SELECT * FROM " + dto.tableName) // expect-finding: kt.sql-injection
        stmt.executeQuery("SELECT * FROM audit WHERE user = '" + principal.name + "'")
    }

    @GetMapping("/reports/{id}")
    fun byId(@PathVariable id: String) {
        stmt.executeQuery("SELECT * FROM reports WHERE id = " + id) // expect-finding: kt.sql-injection
    }
}
