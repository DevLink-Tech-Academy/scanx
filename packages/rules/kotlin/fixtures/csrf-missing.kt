// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
import javax.servlet.http.HttpServletRequest

@RestController
class TransferController {
    // Session-authenticated and no Spring Security in the project.
    @PostMapping("/transfer") // expect-finding: kt.csrf-missing covers: Spring MVC
    fun transfer(request: HttpServletRequest, to: String): String {
        val user = request.getSession().getAttribute("user")
        return "ok"
    }
}
