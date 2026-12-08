// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
import javax.servlet.http.HttpServletRequest;

@RestController
class TransferController {
  // Session-authenticated (HttpSession) and no Spring Security in the project: nothing checks a CSRF token.
  @PostMapping("/transfer") // expect-finding: java.csrf-missing  covers: Spring MVC
  public String transfer(HttpServletRequest request, String to) {
    Object user = request.getSession().getAttribute("user");
    return "ok";
  }
}
